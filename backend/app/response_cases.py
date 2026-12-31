"""Human-governed risk response case management and remediation orchestration.

Cases are created from Phase 16 evidence snapshots. Suggested actions are checklists only:
CyberPulse never executes containment, patching, blocking or changes to monitored assets.
"""
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .db import SessionLocal
from .exposure_threat import _build_report
from .models import (
    ExternalSurfaceAsset,
    ResponseCase,
    ResponseCaseAction,
    ResponseCaseActivity,
)

router = APIRouter(prefix="/api/response-cases", tags=["Risk response orchestration"])

Priority = Literal["critical", "high", "moderate", "contextual", "none"]
CaseStatus = Literal[
    "open", "triaged", "in_progress", "pending_approval",
    "mitigated", "accepted_risk", "closed",
]
ActionStatus = Literal["planned", "in_progress", "completed", "waived"]
ApprovalStatus = Literal["not_required", "pending", "approved", "rejected"]

RESOLVED_STATUSES = {"mitigated", "accepted_risk", "closed"}
CASE_TRANSITIONS = {
    "open": {"triaged", "in_progress", "closed"},
    "triaged": {"in_progress", "pending_approval", "accepted_risk", "closed"},
    "in_progress": {"pending_approval", "mitigated", "accepted_risk", "closed"},
    "pending_approval": {"in_progress", "mitigated", "accepted_risk", "closed"},
    "mitigated": {"in_progress", "closed"},
    "accepted_risk": {"in_progress", "closed"},
    "closed": {"in_progress"},
}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class CaseCreate(BaseModel):
    title: str | None = Field(default=None, max_length=300)
    description: str = Field(default="", max_length=5000)
    owner: str | None = Field(default=None, max_length=160)
    due_at: datetime | None = None
    priority: Priority | None = None


class CasePatch(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=300)
    description: str | None = Field(default=None, max_length=5000)
    status: CaseStatus | None = None
    priority: Priority | None = None
    owner: str | None = Field(default=None, max_length=160)
    due_at: datetime | None = None
    note: str | None = Field(default=None, max_length=4000)


class ActionPatch(BaseModel):
    status: ActionStatus | None = None
    approval_status: ApprovalStatus | None = None
    assignee: str | None = Field(default=None, max_length=160)
    due_at: datetime | None = None
    result_note: str | None = Field(default=None, max_length=4000)
    note: str | None = Field(default=None, max_length=4000)


class ActivityCreate(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


class ActionVerification(BaseModel):
    verification_status: Literal["verified", "ineffective"]
    note: str = Field(min_length=8, max_length=4000)


def require_write_token(
    x_response_cases_token: str | None = Header(default=None, alias="X-Response-Cases-Token"),
):
    expected = os.getenv("RESPONSE_CASES_WRITE_TOKEN", "").strip()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Response case administration is disabled; configure RESPONSE_CASES_WRITE_TOKEN",
        )
    if not x_response_cases_token or not hmac.compare_digest(
        x_response_cases_token.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(status_code=403, detail="A valid response-case administration token is required")


def _actor(value: str | None) -> str:
    label = (value or "operator").strip()
    label = "".join(char for char in label if ord(char) >= 32)
    return (label or "operator")[:160]


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _json_object(value):
    try:
        parsed = json.loads(value or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def build_action_plan(report: dict) -> list[dict]:
    """Build analyst tasks from exact evidence classes; never perform the suggested action."""
    links = report.get("links") or []
    match_types = {item.get("match_type") for item in links}
    signals = report.get("signals") or {}
    plan = []

    def add(key, category, title, description, requires_approval=False):
        plan.append({
            "action_key": key,
            "category": category,
            "title": title,
            "description": description,
            "status": "planned",
            "requires_approval": requires_approval,
            "approval_status": "pending" if requires_approval else "not_required",
        })

    if "exact_cve" in match_types:
        add(
            "validate-cve-applicability", "validation", "Validate vulnerability applicability",
            "Confirm the affected product, exact version, configuration and exposure with an authoritative vendor advisory. A CVE identifier match alone is not proof that this asset is vulnerable.",
        )
        add(
            "review-vulnerability-priority", "triage", "Review CVSS, EPSS and KEV evidence",
            "Review the recorded CVSS/EPSS values, CISA KEV status, due dates and vendor mitigation guidance; document the applicable remediation window.",
        )
        add(
            "prepare-remediation-change", "remediation", "Prepare a remediation or mitigation change",
            "Prepare a scoped patch, upgrade or compensating-control proposal. Record impact, rollback plan and maintenance window; do not apply changes before the required change approval.",
            True,
        )

    if "exact_ioc" in match_types:
        add(
            "validate-ioc-overlap", "validation", "Validate IOC and asset context",
            "Check indicator freshness, source provenance, asset ownership and whether the exact overlap has a benign explanation. The overlap alone does not establish compromise.",
        )
        add(
            "preserve-telemetry", "investigation", "Preserve relevant telemetry",
            "Identify and preserve relevant DNS, proxy, firewall, identity, EDR and application logs under the organization's evidence-handling process.",
        )
        add(
            "prepare-containment-review", "containment", "Prepare a containment proposal for approval",
            "If investigation supports malicious activity, prepare a narrowly scoped block or containment request with business-impact and rollback analysis. CyberPulse does not execute it.",
            True,
        )

    if match_types & {"actor_campaign", "ioc_threat_context", "threat_event"}:
        add(
            "review-threat-context", "analysis", "Review linked threat context",
            "Review the linked event, malware, tool, actor or campaign references and their source evidence. Contextual relationships are not attribution and must not be treated as proof of compromise.",
        )

    if not links:
        add(
            "review-coverage-gaps", "validation", "Review asset coverage and evidence gaps",
            "No supported CVE or IOC overlap was found in the current bounded dataset. Confirm inventory coverage and source freshness; absence of a match is not evidence that the asset is safe.",
        )

    add(
        "verify-and-reassess", "validation", "Verify outcome and reassess exposure",
        "After approved remediation or disposition, verify the outcome using authorized processes and refresh passive evidence and the exposure assessment.",
    )
    return plan


def _case_payload(row: ResponseCase, include_detail=False, db: Session | None = None):
    result = {
        "id": row.id, "case_key": row.case_key, "title": row.title,
        "description": row.description, "organization": row.organization,
        "asset_id": row.asset_id, "asset": _json_object(row.asset_snapshot_json),
        "priority": row.priority, "status": row.status, "owner": row.owner,
        "due_at": row.due_at, "created_by": row.created_by,
        "created_at": row.created_at, "updated_at": row.updated_at,
        "resolved_at": row.resolved_at,
    }
    if db is not None:
        result["action_count"] = db.scalar(
            select(func.count(ResponseCaseAction.id)).where(ResponseCaseAction.case_id == row.id)
        ) or 0
    if include_detail and db is not None:
        actions = db.scalars(
            select(ResponseCaseAction).where(ResponseCaseAction.case_id == row.id)
            .order_by(ResponseCaseAction.created_at, ResponseCaseAction.id)
        ).all()
        activity = db.scalars(
            select(ResponseCaseActivity).where(ResponseCaseActivity.case_id == row.id)
            .order_by(ResponseCaseActivity.created_at.desc(), ResponseCaseActivity.id.desc())
            .limit(250)
        ).all()
        result["evidence_snapshot"] = _json_object(row.evidence_snapshot_json)
        result["actions"] = [_action_payload(item) for item in actions]
        result["activity"] = [_activity_payload(item) for item in activity]
    return result


def _action_payload(row: ResponseCaseAction):
    return {
        "id": row.id, "action_key": row.action_key, "category": row.category,
        "title": row.title, "description": row.description, "status": row.status,
        "requires_approval": row.requires_approval, "approval_status": row.approval_status,
        "assignee": row.assignee, "due_at": row.due_at, "result_note": row.result_note,
        "created_at": row.created_at, "updated_at": row.updated_at,
        "completed_at": row.completed_at,
        "verification_status": row.verification_status,
        "verified_at": row.verified_at, "verified_by": row.verified_by,
        "verification_note": row.verification_note,
    }


def _activity_payload(row: ResponseCaseActivity):
    return {
        "id": row.id, "action_id": row.action_id, "activity_type": row.activity_type,
        "actor": row.actor, "from_value": row.from_value, "to_value": row.to_value,
        "note": row.note, "metadata": _json_object(row.metadata_json),
        "created_at": row.created_at,
    }


def _add_activity(db, case_id, activity_type, actor, note="", action_id=None,
                  from_value=None, to_value=None, metadata=None):
    db.add(ResponseCaseActivity(
        case_id=case_id, action_id=action_id, activity_type=activity_type,
        actor=_actor(actor), from_value=str(from_value)[:500] if from_value is not None else None,
        to_value=str(to_value)[:500] if to_value is not None else None,
        note=(note or "").strip(), metadata_json=_json(metadata or {}),
        created_at=datetime.now(timezone.utc),
    ))


def _case_key():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"CPR-{stamp}-{secrets.token_hex(4).upper()}"


def _case_filters(query, status, priority, organization, owner, overdue_only):
    if status:
        query = query.where(ResponseCase.status == status)
    if priority:
        query = query.where(ResponseCase.priority == priority)
    if organization:
        query = query.where(ResponseCase.organization == organization)
    if owner:
        query = query.where(func.lower(ResponseCase.owner) == owner.strip().casefold())
    if overdue_only:
        now = datetime.now(timezone.utc)
        query = query.where(
            ResponseCase.due_at.is_not(None), ResponseCase.due_at < now,
            ResponseCase.status.not_in(sorted(RESOLVED_STATUSES)),
        )
    return query


@router.get("/summary")
def response_case_summary(db: Session = Depends(get_db)):
    status_counts = dict(db.execute(
        select(ResponseCase.status, func.count(ResponseCase.id)).group_by(ResponseCase.status)
    ).all())
    priority_counts = dict(db.execute(
        select(ResponseCase.priority, func.count(ResponseCase.id)).group_by(ResponseCase.priority)
    ).all())
    now = datetime.now(timezone.utc)
    overdue = db.scalar(select(func.count(ResponseCase.id)).where(
        ResponseCase.due_at.is_not(None), ResponseCase.due_at < now,
        ResponseCase.status.not_in(sorted(RESOLVED_STATUSES)),
    )) or 0
    total = sum(status_counts.values())
    open_count = sum(count for status, count in status_counts.items() if status not in RESOLVED_STATUSES)
    return {
        "total_cases": total, "open_cases": open_count, "overdue_cases": overdue,
        "by_status": status_counts, "by_priority": priority_counts,
        "write_enabled": bool(os.getenv("RESPONSE_CASES_WRITE_TOKEN", "").strip()),
        "interpretation": "Cases are analyst-managed work records based on stored intelligence evidence, not incident or compromise declarations.",
    }


@router.get("")
def list_response_cases(
    status: str | None = Query(None, pattern="^(open|triaged|in_progress|pending_approval|mitigated|accepted_risk|closed)$"),
    priority: str | None = Query(None, pattern="^(critical|high|moderate|contextual|none)$"),
    organization: str | None = Query(None, min_length=1, max_length=160),
    owner: str | None = Query(None, min_length=1, max_length=160),
    overdue_only: bool = Query(False),
    q: str | None = Query(None, min_length=1, max_length=200),
    limit: int = Query(100, ge=1, le=250),
    offset: int = Query(0, ge=0, le=100000),
    db: Session = Depends(get_db),
):
    base = _case_filters(select(ResponseCase), status, priority, organization, owner, overdue_only)
    term = (q or "").strip()
    if term:
        pattern = f"%{term.replace('%', '').replace('_', ' ')}%"
        base = base.where(or_(
            ResponseCase.case_key.ilike(pattern), ResponseCase.title.ilike(pattern),
            ResponseCase.description.ilike(pattern), ResponseCase.organization.ilike(pattern),
            ResponseCase.owner.ilike(pattern),
        ))
    count_query = select(func.count()).select_from(base.subquery())
    count = db.scalar(count_query) or 0
    rows = db.scalars(base.order_by(
        ResponseCase.due_at.asc().nullslast(), ResponseCase.updated_at.desc(), ResponseCase.id.desc()
    ).offset(offset).limit(limit)).all()
    return {
        "items": [_case_payload(row, db=db) for row in rows],
        "count": count, "limit": limit, "offset": offset,
        "ordering": "due_at_then_updated_at",
    }


@router.post("/from-asset/{asset_id}", status_code=201, dependencies=[Depends(require_write_token)])
def create_response_case_from_asset(
    asset_id: int,
    payload: CaseCreate,
    x_response_actor: str | None = Header(default=None, alias="X-Response-Actor"),
    db: Session = Depends(get_db),
):
    asset = db.get(ExternalSurfaceAsset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="External surface asset not found")
    report = _build_report(db, [asset])[0]
    asset_snapshot = report["asset"]
    evidence_snapshot = {
        "source": "CyberPulse Phase 16 exposure-to-threat correlation",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "priority": report["priority"],
        "signals": report["signals"],
        "links": report["links"][:100],
        "interpretation": report["interpretation"],
    }
    priority = payload.priority or report["priority"]
    title = (payload.title or "").strip() or f"Exposure response — {asset.asset_value}"
    description = payload.description.strip() or (
        f"Analyst response case opened from {report['link_count']} evidence link(s). "
        "Validate applicability and context before declaring an incident or applying a change."
    )
    now = datetime.now(timezone.utc)
    actor = _actor(x_response_actor)
    row = ResponseCase(
        case_key=_case_key(), title=title[:300], description=description,
        organization=asset.organization, asset_id=asset.id,
        asset_snapshot_json=_json(asset_snapshot),
        evidence_snapshot_json=_json(evidence_snapshot),
        priority=priority, status="open",
        owner=(payload.owner or "").strip() or None,
        due_at=payload.due_at, created_by=actor, created_at=now, updated_at=now,
    )
    db.add(row)
    db.flush()
    plan = build_action_plan(report)
    for item in plan:
        db.add(ResponseCaseAction(
            case_id=row.id, action_key=item["action_key"], category=item["category"],
            title=item["title"], description=item["description"], status="planned",
            requires_approval=item["requires_approval"], approval_status=item["approval_status"],
            created_at=now, updated_at=now,
        ))
    _add_activity(
        db, row.id, "case_created", actor,
        note="Case created from a Phase 16 exposure-to-threat evidence snapshot.",
        metadata={"asset_id": asset.id, "link_count": report["link_count"], "priority": priority},
    )
    db.commit()
    db.refresh(row)
    return _case_payload(row, include_detail=True, db=db)


@router.get("/{case_id}")
def get_response_case(case_id: int, db: Session = Depends(get_db)):
    row = db.get(ResponseCase, case_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Response case not found")
    return _case_payload(row, include_detail=True, db=db)


@router.patch("/{case_id}", dependencies=[Depends(require_write_token)])
def update_response_case(
    case_id: int,
    payload: CasePatch,
    x_response_actor: str | None = Header(default=None, alias="X-Response-Actor"),
    db: Session = Depends(get_db),
):
    row = db.get(ResponseCase, case_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Response case not found")
    changes = payload.dict(exclude_unset=True)
    actor = _actor(x_response_actor)
    note = (changes.pop("note", None) or "").strip()
    now = datetime.now(timezone.utc)

    if "status" in changes:
        new_status = changes["status"]
        if new_status is None:
            raise HTTPException(status_code=422, detail="Case status cannot be null")
        if new_status != row.status and new_status not in CASE_TRANSITIONS[row.status]:
            raise HTTPException(status_code=409, detail=f"Invalid case status transition: {row.status} -> {new_status}")
        if new_status in {"closed", "accepted_risk"} and not note:
            raise HTTPException(status_code=422, detail="A resolution or risk-acceptance note is required")
    if "priority" in changes and changes["priority"] is None:
        raise HTTPException(status_code=422, detail="Case priority cannot be null")
    old_values = {}
    for field in ("title", "description", "priority", "owner", "due_at", "status"):
        if field not in changes:
            continue
        value = changes[field]
        if field in {"title", "description"} and value is None:
            raise HTTPException(status_code=422, detail=f"{field} cannot be null")
        if field in {"title", "description"}:
            value = value.strip()
            if not value:
                raise HTTPException(status_code=422, detail=f"{field} cannot be blank")
        if field == "owner":
            value = (value or "").strip() or None
        old_values[field] = getattr(row, field)
        setattr(row, field, value)
        if old_values[field] != value:
            _add_activity(
                db, row.id, f"{field}_changed", actor, note=note,
                from_value=old_values[field], to_value=value,
            )
    if "status" in changes and changes["status"] in RESOLVED_STATUSES:
        row.resolved_at = row.resolved_at or now
    elif "status" in changes and changes["status"] not in RESOLVED_STATUSES:
        row.resolved_at = None
    if note and not any(field != "note" for field in changes):
        _add_activity(db, row.id, "analyst_note", actor, note=note)
    row.updated_at = now
    db.commit()
    db.refresh(row)
    return _case_payload(row, include_detail=True, db=db)


@router.patch("/{case_id}/actions/{action_id}", dependencies=[Depends(require_write_token)])
def update_response_case_action(
    case_id: int,
    action_id: int,
    payload: ActionPatch,
    x_response_actor: str | None = Header(default=None, alias="X-Response-Actor"),
    db: Session = Depends(get_db),
):
    case = db.get(ResponseCase, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Response case not found")
    action = db.scalar(select(ResponseCaseAction).where(
        ResponseCaseAction.id == action_id, ResponseCaseAction.case_id == case_id
    ))
    if action is None:
        raise HTTPException(status_code=404, detail="Response action not found")
    changes = payload.dict(exclude_unset=True)
    actor = _actor(x_response_actor)
    note = (changes.pop("note", None) or "").strip()
    now = datetime.now(timezone.utc)

    if "status" in changes and changes["status"] is None:
        raise HTTPException(status_code=422, detail="Action status cannot be null")
    if "approval_status" in changes and changes["approval_status"] is None:
        raise HTTPException(status_code=422, detail="Action approval status cannot be null")
    if changes.get("approval_status") in {"approved", "rejected"} and not note:
        raise HTTPException(status_code=422, detail="An approval or rejection note is required")
    new_approval = changes.get("approval_status", action.approval_status)
    new_status = changes.get("status", action.status)
    if action.requires_approval and new_approval == "not_required":
        raise HTTPException(status_code=422, detail="Approval cannot be waived for this action")
    if action.requires_approval and new_status in {"in_progress", "completed"} and new_approval != "approved":
        raise HTTPException(status_code=409, detail="This action requires explicit analyst approval before work can start")
    if new_status in {"completed", "waived"} and action.requires_approval and new_approval != "approved" and new_status == "completed":
        raise HTTPException(status_code=409, detail="This action cannot be completed without approval")
    if new_status == "waived" and not note:
        raise HTTPException(status_code=422, detail="A note is required when waiving an action")

    for field in ("status", "approval_status", "assignee", "due_at", "result_note"):
        if field not in changes:
            continue
        value = changes[field]
        if field == "assignee":
            value = (value or "").strip() or None
        if field == "result_note":
            value = (value or "").strip()
        old = getattr(action, field)
        setattr(action, field, value)
        if old != value:
            _add_activity(
                db, case.id,
                "action_approval_changed" if field == "approval_status" else "action_updated",
                actor, note=note, action_id=action.id, from_value=old, to_value=value,
                metadata={"action_key": action.action_key, "field": field},
            )
    if "status" in changes:
        action.completed_at = now if changes["status"] == "completed" else None
        if changes["status"] != "completed" and action.verification_status != "not_assessed":
            previous_verification = action.verification_status
            action.verification_status = "not_assessed"
            action.verified_at = None
            action.verified_by = None
            action.verification_note = ""
            _add_activity(
                db, case.id, "action_verification_reset", actor,
                note="Verification reset because the completed task was reopened.",
                action_id=action.id, from_value=previous_verification, to_value="not_assessed",
                metadata={"action_key": action.action_key},
            )
    action.updated_at = now
    case.updated_at = now
    db.commit()
    db.refresh(action)
    return _case_payload(case, include_detail=True, db=db)


@router.post("/{case_id}/actions/{action_id}/verify", dependencies=[Depends(require_write_token)])
def verify_response_case_action(
    case_id: int,
    action_id: int,
    payload: ActionVerification,
    x_response_actor: str | None = Header(default=None, alias="X-Response-Actor"),
    db: Session = Depends(get_db),
):
    case = db.get(ResponseCase, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Response case not found")
    action = db.scalar(select(ResponseCaseAction).where(
        ResponseCaseAction.id == action_id, ResponseCaseAction.case_id == case_id
    ))
    if action is None:
        raise HTTPException(status_code=404, detail="Response action not found")
    if action.category not in {"remediation", "containment"}:
        raise HTTPException(status_code=409, detail="Only remediation or containment actions are eligible for outcome verification")
    if action.status != "completed":
        raise HTTPException(status_code=409, detail="Only completed actions can be independently verified")
    if action.requires_approval and action.approval_status != "approved":
        raise HTTPException(status_code=409, detail="Approval must be recorded before verification")
    actor = _actor(x_response_actor)
    note = payload.note.strip()
    if len(note) < 8:
        raise HTTPException(status_code=422, detail="Verification evidence note must contain at least 8 characters")
    now = datetime.now(timezone.utc)
    previous = action.verification_status
    action.verification_status = payload.verification_status
    action.verified_at = now
    action.verified_by = actor
    action.verification_note = note
    action.updated_at = now
    case.updated_at = now
    _add_activity(
        db, case.id, "action_outcome_verified", actor, note=note,
        action_id=action.id, from_value=previous, to_value=payload.verification_status,
        metadata={"action_key": action.action_key, "verification_status": payload.verification_status},
    )
    db.commit()
    db.refresh(action)
    return _case_payload(case, include_detail=True, db=db)


@router.post("/{case_id}/activities", status_code=201, dependencies=[Depends(require_write_token)])
def add_response_case_activity(
    case_id: int,
    payload: ActivityCreate,
    x_response_actor: str | None = Header(default=None, alias="X-Response-Actor"),
    db: Session = Depends(get_db),
):
    row = db.get(ResponseCase, case_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Response case not found")
    note = payload.note.strip()
    if not note:
        raise HTTPException(status_code=422, detail="Activity note cannot be blank")
    _add_activity(db, row.id, "analyst_note", x_response_actor, note=note)
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return _case_payload(row, include_detail=True, db=db)
