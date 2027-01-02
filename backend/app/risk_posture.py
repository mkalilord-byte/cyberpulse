"""Read-only continuous risk posture and verified remediation effectiveness.

Risk scores are averages of the latest passive external-surface assessments. Trend deltas
compare only assets present in both snapshots; they are observational, not causal proof
that a particular remediation caused a score change.
"""
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import ExternalSurfaceAsset, RiskPostureSnapshot

router = APIRouter(prefix="/api/risk-posture", tags=["Continuous Risk Posture"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _object(value):
    try:
        parsed = json.loads(value or "{}") if isinstance(value, str) else value
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def _metric(row):
    verification_total = row.verified_actions + row.ineffective_actions
    effectiveness = (
        round(row.verified_actions / verification_total * 100, 1)
        if verification_total else None
    )
    return {
        "id": row.id,
        "scope": row.scope_key,
        "captured_at": row.captured_at,
        "exposure_risk_score": row.exposure_risk_score,
        "posture_score": round(100 - row.exposure_risk_score, 1) if row.exposure_risk_score is not None and row.coverage_percent > 0 else None,
        "coverage_percent": row.coverage_percent,
        "asset_count": row.asset_count,
        "assessed_asset_count": row.assessed_asset_count,
        "critical_assets": row.critical_assets,
        "high_assets": row.high_assets,
        "open_cases": row.open_cases,
        "overdue_cases": row.overdue_cases,
        "planned_actions": row.planned_actions,
        "completed_actions": row.completed_actions,
        "verified_actions": row.verified_actions,
        "ineffective_actions": row.ineffective_actions,
        "awaiting_verification": row.awaiting_verification,
        "verification_sample_count": verification_total,
        "verification_effectiveness_percent": effectiveness,
        "assets": _object(row.data_json).get("assets", {}),
        "assessment_status": "insufficient_evidence" if row.coverage_percent <= 0 or row.exposure_risk_score is None else "assessed",
    }


def compare_snapshots(current: dict, previous: dict | None):
    """Compare risk only on the intersection of exact asset IDs."""
    if not previous:
        return {
            "comparable": False, "reason": "first_snapshot",
            "matched_assets": 0, "risk_delta": None, "direction": "not_comparable",
        }
    current_assets = current.get("assets") or {}
    previous_assets = previous.get("assets") or {}
    matched = sorted(set(current_assets) & set(previous_assets))
    before = []
    after = []
    for asset_id in matched:
        old_score = previous_assets[asset_id].get("risk_score")
        new_score = current_assets[asset_id].get("risk_score")
        if old_score is None or new_score is None:
            continue
        try:
            old_score, new_score = float(old_score), float(new_score)
        except (TypeError, ValueError):
            continue
        if not (0 <= old_score <= 100 and 0 <= new_score <= 100):
            continue
        before.append(old_score)
        after.append(new_score)
    if not before:
        return {
            "comparable": False, "reason": "no_shared_assessed_assets",
            "matched_assets": 0, "risk_delta": None, "direction": "not_comparable",
            "added_assets": len(set(current_assets) - set(previous_assets)),
            "removed_assets": len(set(previous_assets) - set(current_assets)),
        }
    before_mean = sum(before) / len(before)
    after_mean = sum(after) / len(after)
    delta = round(after_mean - before_mean, 1)
    return {
        "comparable": True, "reason": "exact_asset_intersection",
        "matched_assets": len(before),
        "previous_matched_risk": round(before_mean, 1),
        "current_matched_risk": round(after_mean, 1),
        "risk_delta": delta,
        "direction": "increased" if delta > 0 else "decreased" if delta < 0 else "stable",
        "added_assets": len(set(current_assets) - set(previous_assets)),
        "removed_assets": len(set(previous_assets) - set(current_assets)),
        "interpretation": "Observed risk-score movement for the exact shared asset set. It is not proof that a specific action caused the change.",
    }


def _rows(db: Session, scope: str, limit: int):
    return db.scalars(
        select(RiskPostureSnapshot)
        .where(RiskPostureSnapshot.scope_key == scope)
        .order_by(RiskPostureSnapshot.captured_at.desc(), RiskPostureSnapshot.id.desc())
        .limit(limit)
    ).all()


def _with_comparison(row, previous):
    current = _metric(row)
    current["comparison"] = compare_snapshots(current, _metric(previous) if previous else None)
    return current


@router.get("/summary")
def risk_posture_summary(db: Session = Depends(get_db)):
    global_rows = _rows(db, "*", 2)
    if not global_rows:
        return {
            "status": "awaiting_first_collector_cycle",
            "latest": None, "organizations": [],
            "interpretation": "A first snapshot is recorded automatically after the next successful collector assessment cycle. No inventory or no assessed assets is not interpreted as zero risk.",
        }
    latest = _with_comparison(global_rows[0], global_rows[1] if len(global_rows) > 1 else None)
    scopes = db.scalars(
        select(RiskPostureSnapshot)
        .where(RiskPostureSnapshot.scope_key != "*")
        .order_by(RiskPostureSnapshot.scope_key, RiskPostureSnapshot.captured_at.desc(), RiskPostureSnapshot.id.desc())
        .limit(2000)
    ).all()
    latest_by_scope = {}
    previous_by_scope = {}
    for row in scopes:
        if row.scope_key not in latest_by_scope:
            latest_by_scope[row.scope_key] = row
        elif row.scope_key not in previous_by_scope:
            previous_by_scope[row.scope_key] = row
    organizations = [
        _with_comparison(row, previous_by_scope.get(scope))
        for scope, row in sorted(latest_by_scope.items(), key=lambda item: (
            item[1].exposure_risk_score is not None,
            item[1].exposure_risk_score if item[1].exposure_risk_score is not None else -1,
        ), reverse=True)
    ]
    return {
        "status": "assessed" if latest["exposure_risk_score"] is not None and latest["coverage_percent"] > 0 else "insufficient_evidence",
        "latest": latest, "organizations": organizations,
        "interpretation": ("Insufficient evidence: coverage is zero or no usable risk score is available. A zero exposure score must not be interpreted as low risk." if latest["assessment_status"] == "insufficient_evidence" else "Risk posture reflects the latest passive external-surface assessments. Remediation effectiveness counts only actions explicitly verified or marked ineffective with analyst evidence. Completed but unverified actions remain pending verification."),
    }


@router.get("/history")
def risk_posture_history(
    organization: str | None = Query(None, min_length=1, max_length=160),
    limit: int = Query(30, ge=1, le=180),
    db: Session = Depends(get_db),
):
    scope = organization.strip() if organization else "*"
    rows = list(reversed(_rows(db, scope, limit + 1)))
    history = []
    previous = None
    for row in rows:
        metric = _metric(row)
        metric["comparison"] = compare_snapshots(metric, _metric(previous) if previous else None)
        history.append(metric)
        previous = row
    history = history[-limit:]
    return {
        "scope": scope, "count": len(history), "history": history,
        "note": "Risk deltas use only exact assets assessed in both snapshots. Inventory additions/removals are reported separately; trend movement is observational, not causal.",
    }


@router.get("/assets/{asset_id}")
def risk_posture_asset_history(
    asset_id: int,
    limit: int = Query(30, ge=1, le=180),
    db: Session = Depends(get_db),
):
    asset = db.get(ExternalSurfaceAsset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="External surface asset not found")
    rows = list(reversed(_rows(db, asset.organization, limit)))
    history = []
    for row in rows:
        assets = _object(row.data_json).get("assets", {})
        item = assets.get(str(asset_id))
        if item is not None:
            history.append({
                "scope": row.scope_key, "captured_at": row.captured_at,
                "risk_score": item.get("risk_score"), "risk_band": item.get("risk_band"),
                "coverage_percent": item.get("coverage_percent"),
            })
    if not history:
        raise HTTPException(status_code=404, detail="No posture history is available for this asset")
    return {"asset_id": asset_id, "count": len(history), "history": history}
