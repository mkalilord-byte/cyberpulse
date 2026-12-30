"""Read-only API for passive external attack-surface intelligence."""
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import (ExternalSurfaceAsset, ExternalSurfaceObservation, ExternalSurfaceAssessment, Event, IOC,
    AttackObject, IntelligenceCorrelation)

router = APIRouter(prefix="/api/surface", tags=["External attack surface"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _json_object(value):
    try:
        parsed = json.loads(value or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def _asset_payload(row):
    metadata = _json_object(row.metadata_json)
    score = row.risk_score
    band = ("elevated" if score is not None and score >= 65 else
            "moderate" if score is not None and score >= 40 else
            "observed" if score is not None else "unscored")
    return {
        "id": row.id, "asset_key": row.asset_key, "organization": row.organization,
        "root_domain": row.root_domain, "asset_type": row.asset_type,
        "asset_value": row.asset_value, "source": row.source_name, "source_url": row.source_url,
        "first_seen": row.first_seen, "last_seen": row.last_seen, "status": row.status,
        "confidence": row.confidence, "exposure_score": score, "exposure_band": band,
        "metadata": metadata,
    }


def _assessment_payload(row):
    return {
        "id": row.id, "asset_id": row.asset_id, "assessed_at": row.assessed_at,
        "risk_score": row.risk_score, "risk_band": row.risk_band,
        "confidence": row.confidence, "coverage_percent": row.coverage_percent,
        "factors": _json_object(row.factors_json),
        "evidence": _json_object(row.evidence_json),
    }


@router.get("/summary")
def surface_summary(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count(ExternalSurfaceAsset.id))) or 0
    by_type = dict(db.execute(select(ExternalSurfaceAsset.asset_type,
        func.count(ExternalSurfaceAsset.id)).group_by(ExternalSurfaceAsset.asset_type)).all())
    by_org = dict(db.execute(select(ExternalSurfaceAsset.organization,
        func.count(ExternalSurfaceAsset.id)).group_by(ExternalSurfaceAsset.organization)).all())
    observations = db.scalar(select(func.count(ExternalSurfaceObservation.id))) or 0
    latest = db.scalar(select(func.max(ExternalSurfaceObservation.observed_at)))
    scored = db.scalar(select(func.count(ExternalSurfaceAsset.id)).where(
        ExternalSurfaceAsset.risk_score.is_not(None))) or 0
    assessment_count = db.scalar(select(func.count(ExternalSurfaceAssessment.id))) or 0
    latest_assessment_ids = select(
        func.max(ExternalSurfaceAssessment.id).label("assessment_id")
    ).group_by(ExternalSurfaceAssessment.asset_id).subquery()
    risk_bands = dict(db.execute(select(ExternalSurfaceAssessment.risk_band,
        func.count(ExternalSurfaceAssessment.id)).where(
        ExternalSurfaceAssessment.id.in_(select(latest_assessment_ids.c.assessment_id))
    ).group_by(ExternalSurfaceAssessment.risk_band)).all())
    return {"total_assets": total, "total_observations": observations, "scored_assets": scored,
        "assessment_snapshots": assessment_count, "risk_bands": risk_bands,
        "by_type": by_type, "by_organization": by_org, "last_observed_at": latest,
        "shodan_assets": db.scalar(select(func.count(ExternalSurfaceAsset.id)).where(
            ExternalSurfaceAsset.source_name.like("Shodan%"))) or 0,
        "collection_mode": "passive_public_sources_only"}


@router.get("/organizations")
def surface_organizations(db: Session = Depends(get_db)):
    rows = db.execute(select(
        ExternalSurfaceAsset.organization,
        func.count(ExternalSurfaceAsset.id).label("asset_count"),
        func.count(ExternalSurfaceAsset.id).filter(ExternalSurfaceAsset.asset_type == "subdomain").label("subdomains"),
        func.count(ExternalSurfaceAsset.id).filter(ExternalSurfaceAsset.asset_type == "certificate").label("certificates"),
        func.count(ExternalSurfaceAsset.id).filter(ExternalSurfaceAsset.asset_type == "ip").label("ips"),
        func.count(ExternalSurfaceAsset.id).filter(ExternalSurfaceAsset.asset_type == "service").label("services"),
        func.max(ExternalSurfaceAsset.last_seen).label("last_seen"),
    ).group_by(ExternalSurfaceAsset.organization).order_by(func.count(ExternalSurfaceAsset.id).desc())).mappings().all()
    return {"items": [dict(row) for row in rows], "count": len(rows)}


@router.get("/assets")
def surface_assets(
    q: str | None = Query(None, min_length=1, max_length=253),
    asset_type: str | None = Query(None, pattern="^(domain|subdomain|certificate|ip|service|nameserver)$"),
    organization: str | None = Query(None, min_length=1, max_length=160),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100000),
    db: Session = Depends(get_db),
):
    query = select(ExternalSurfaceAsset).order_by(ExternalSurfaceAsset.last_seen.desc(), ExternalSurfaceAsset.id.desc())
    if q:
        literal = q.strip().replace("%", "").replace("_", "")
        if literal:
            query = query.where(ExternalSurfaceAsset.asset_value.ilike("%" + literal + "%"))
    if asset_type:
        query = query.where(ExternalSurfaceAsset.asset_type == asset_type)
    if organization:
        query = query.where(ExternalSurfaceAsset.organization == organization)
    rows = db.scalars(query.offset(offset).limit(limit)).all()
    return {"items": [_asset_payload(row) for row in rows], "count": len(rows), "limit": limit, "offset": offset}


@router.get("/assets/{asset_id}")
def surface_asset_detail(asset_id: int, db: Session = Depends(get_db)):
    row = db.get(ExternalSurfaceAsset, asset_id)
    if row is None:
        raise HTTPException(status_code=404, detail="External surface asset not found")
    observations = db.scalars(select(ExternalSurfaceObservation).where(
        ExternalSurfaceObservation.asset_id == asset_id).order_by(
        ExternalSurfaceObservation.observed_at.desc(), ExternalSurfaceObservation.id.desc()).limit(100)).all()
    metadata = _json_object(row.metadata_json)
    cves = sorted({str(value).upper() for value in metadata.get("vulnerabilities", [])
                   if str(value).upper().startswith("CVE-")})[:100]
    events = db.scalars(select(Event).where(Event.external_id.in_(cves)).order_by(
        Event.published_at.desc().nullslast(), Event.id.desc()).limit(100)).all() if cves else []
    ioc_values = {row.asset_value}
    if row.root_domain:
        ioc_values.add(row.root_domain)
    if row.asset_type == "service" and ":" in row.asset_value:
        ioc_values.add(row.asset_value.rsplit(":", 1)[0])
    iocs = db.scalars(select(IOC).where(IOC.ioc_value.in_(ioc_values)).limit(50)).all()
    ioc_ids = [item.id for item in iocs]
    related_campaigns = []
    if ioc_ids:
        links = db.execute(select(IntelligenceCorrelation, AttackObject).join(
            AttackObject, AttackObject.id == IntelligenceCorrelation.attack_object_id
        ).where(IntelligenceCorrelation.ioc_id.in_(ioc_ids),
            AttackObject.object_type.in_(["intrusion-set", "threat-actor", "campaign", "malware", "tool"])).order_by(
            IntelligenceCorrelation.confidence.desc(), IntelligenceCorrelation.id.desc()).limit(100)).all()
        related_campaigns = [{"name": entity.name, "object_type": entity.object_type,
            "stix_id": entity.stix_id, "confidence": link.confidence,
            "relationship": link.correlation_type, "evidence": link.evidence}
            for link, entity in links]
    latest_assessment = db.scalar(select(ExternalSurfaceAssessment).where(
        ExternalSurfaceAssessment.asset_id == asset_id).order_by(
        ExternalSurfaceAssessment.assessed_at.desc(), ExternalSurfaceAssessment.id.desc()).limit(1))
    return {"asset": _asset_payload(row),
        "assessment": _assessment_payload(latest_assessment) if latest_assessment else None,
        "observations": [{"id": item.id, "observed_at": item.observed_at,
            "source": item.source_name, "type": item.observation_type,
            "evidence": _json_object(item.evidence_json), "source_url": item.source_url}
            for item in observations],
        "related_cves": cves,
        "related_vulnerabilities": [{"id": event.id, "cve": event.external_id, "title": event.title,
            "source": event.source_name, "cvss": event.cvss_score, "epss": event.epss_score,
            "kev_date_added": event.kev_date_added, "url": event.url} for event in events],
        "related_iocs": [{"id": item.id, "ioc": item.ioc_value, "type": item.ioc_type,
            "reputation_score": item.reputation_score, "confidence_score": item.confidence_score,
            "source": item.source_name, "reference": item.reference} for item in iocs],
        "related_campaigns": related_campaigns}


@router.get("/prioritization")
def surface_prioritization(
    risk_band: str | None = Query(None, pattern="^(critical|high|moderate|low|provisional|insufficient_evidence)$"),
    organization: str | None = Query(None, min_length=1, max_length=160),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100000),
    db: Session = Depends(get_db),
):
    latest_ids = select(func.max(ExternalSurfaceAssessment.id).label("assessment_id")).group_by(
        ExternalSurfaceAssessment.asset_id).subquery()
    query = select(ExternalSurfaceAssessment, ExternalSurfaceAsset).join(
        latest_ids, latest_ids.c.assessment_id == ExternalSurfaceAssessment.id
    ).join(ExternalSurfaceAsset, ExternalSurfaceAsset.id == ExternalSurfaceAssessment.asset_id)
    if risk_band:
        query = query.where(ExternalSurfaceAssessment.risk_band == risk_band)
    if organization:
        query = query.where(ExternalSurfaceAsset.organization == organization)
    rows = db.execute(query.order_by(ExternalSurfaceAssessment.risk_score.desc(),
        ExternalSurfaceAssessment.assessed_at.desc()).offset(offset).limit(limit)).all()
    return {"items": [{"asset": _asset_payload(asset), "assessment": _assessment_payload(assessment)}
        for assessment, asset in rows], "count": len(rows), "limit": limit, "offset": offset,
        "ordering": "risk_score_desc", "interpretation": "Evidence-weighted triage score; provisional and insufficient-evidence bands must not be interpreted as low risk."}


@router.get("/assets/{asset_id}/assessment")
def surface_asset_assessment(asset_id: int, db: Session = Depends(get_db)):
    if db.get(ExternalSurfaceAsset, asset_id) is None:
        raise HTTPException(status_code=404, detail="External surface asset not found")
    row = db.scalar(select(ExternalSurfaceAssessment).where(
        ExternalSurfaceAssessment.asset_id == asset_id).order_by(
        ExternalSurfaceAssessment.assessed_at.desc(), ExternalSurfaceAssessment.id.desc()).limit(1))
    if row is None:
        raise HTTPException(status_code=404, detail="No exposure assessment is available for this asset")
    return _assessment_payload(row)


@router.get("/timeline")
def surface_timeline(
    organization: str | None = Query(None, min_length=1, max_length=160),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = select(ExternalSurfaceObservation, ExternalSurfaceAsset).join(
        ExternalSurfaceAsset, ExternalSurfaceAsset.id == ExternalSurfaceObservation.asset_id
    ).order_by(ExternalSurfaceObservation.observed_at.desc(), ExternalSurfaceObservation.id.desc())
    if organization:
        query = query.where(ExternalSurfaceAsset.organization == organization)
    rows = db.execute(query.limit(limit)).all()
    return {"items": [{"id": obs.id, "observed_at": obs.observed_at,
        "organization": asset.organization, "asset_id": asset.id, "asset_type": asset.asset_type,
        "asset_value": asset.asset_value, "source": obs.source_name,
        "observation_type": obs.observation_type, "type": obs.observation_type, "evidence": _json_object(obs.evidence_json),
        "source_url": obs.source_url} for obs, asset in rows], "count": len(rows)}


@router.get("/organizations/{organization}")
def surface_organization_profile(organization: str, db: Session = Depends(get_db)):
    assets = db.scalars(select(ExternalSurfaceAsset).where(
        ExternalSurfaceAsset.organization == organization).order_by(
        ExternalSurfaceAsset.last_seen.desc(), ExternalSurfaceAsset.id.desc()).limit(500)).all()
    if not assets:
        raise HTTPException(status_code=404, detail="Organization exposure profile not found")
    counts = {}
    for asset in assets:
        counts[asset.asset_type] = counts.get(asset.asset_type, 0) + 1
    scored = [asset.risk_score for asset in assets if asset.risk_score is not None]
    observations = db.scalar(select(func.count(ExternalSurfaceObservation.id)).join(
        ExternalSurfaceAsset, ExternalSurfaceAsset.id == ExternalSurfaceObservation.asset_id
    ).where(ExternalSurfaceAsset.organization == organization)) or 0
    return {"organization": organization, "asset_count": len(assets), "observation_count": observations,
        "asset_counts": counts, "average_exposure_signal": round(sum(scored)/len(scored), 1) if scored else None,
        "last_seen": max(asset.last_seen for asset in assets),
        "assets": [_asset_payload(asset) for asset in assets],
        "assessment_note": "Passive public-data inventory only. The exposure signal is a heuristic, not a validated risk rating; absence of an observation does not prove absence of an asset."}
