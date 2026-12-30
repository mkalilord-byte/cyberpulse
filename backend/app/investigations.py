"""Read-only threat hunting and investigation workspace.

All investigation pivots are derived from persisted public-source records and
explicit correlation evidence. This module does not infer actor attribution,
campaign identity, causality, or incident confirmation.
"""
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import (
    AttackObject, AttackRelationship, Event, IOC, IOCSourceObservation,
    IntelligenceCorrelation,
)

router = APIRouter(prefix="/api/investigations", tags=["threat-hunting-investigations"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _json_list(value):
    try:
        parsed = json.loads(value or "[]")
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _event_payload(row):
    return {
        "id": row.id, "title": row.title, "summary": (row.summary or "")[:1600],
        "source": row.source_name, "category": row.category, "url": row.url,
        "published_at": row.published_at, "collected_at": row.collected_at,
        "external_id": row.external_id, "severity": row.cvss_severity or row.severity,
        "cvss": row.cvss_score, "epss": row.epss_score,
    }


def _ioc_payload(row):
    return {
        "id": row.id, "value": row.ioc_value, "type": row.ioc_type,
        "source": row.source_name, "threat_type": row.threat_type,
        "malware": row.malware, "confidence": row.confidence,
        "reputation_score": row.reputation_score,
        "confidence_score": row.confidence_score,
        "freshness_score": row.freshness_score, "source_count": row.source_count,
        "first_seen": row.first_seen, "last_seen": row.last_seen,
        "reference": row.reference, "tags": _json_list(row.tags),
        "scoring_evidence": row.scoring_evidence,
    }


def _entity_payload(row):
    return {
        "stix_id": row.stix_id, "id": row.external_id, "type": row.object_type,
        "name": row.name, "description": (row.description or "")[:5000],
        "aliases": _json_list(row.aliases), "url": row.url,
        "modified_at": row.modified_at, "source_version": row.source_version,
    }


def _correlation_payload(row, ioc=None, event=None, entity=None):
    return {
        "id": row.id, "type": row.correlation_type, "confidence": row.confidence,
        "evidence": row.evidence, "created_at": row.created_at,
        "ioc": ioc.ioc_value if ioc else None,
        "event": event.title if event else None,
        "event_id": event.id if event else row.event_id,
        "entity": entity.name if entity else None,
        "entity_id": entity.stix_id if entity else None,
    }


def _timeline_sort_key(item):
    """Return a comparable UTC timestamp for nullable/naive DB datetimes."""
    value = item.get("timestamp")
    if value is None:
        return float("-inf")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


@router.get("/search")
def investigation_search(
    q: str = Query(..., min_length=2, max_length=160),
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Search IOC, event and ATT&CK actor/campaign evidence for an investigation pivot."""
    term = q.strip().replace("%", "").replace("_", " ")
    if len(term) < 2:
        raise HTTPException(status_code=422, detail="Search term must contain at least two characters")
    pattern = f"%{term}%"
    iocs = db.scalars(select(IOC).where(or_(
        IOC.ioc_value.ilike(pattern), IOC.malware.ilike(pattern),
        IOC.threat_type.ilike(pattern), IOC.ioc_type.ilike(pattern),
    )).order_by(IOC.reputation_score.desc().nullslast(), IOC.last_seen.desc().nullslast())
      .limit(limit)).all()
    events = db.scalars(select(Event).where(or_(
        Event.title.ilike(pattern), Event.summary.ilike(pattern),
        Event.external_id.ilike(pattern),
    )).order_by(Event.published_at.desc().nullslast(), Event.id.desc()).limit(limit)).all()
    entities = db.scalars(select(AttackObject).where(
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
        AttackObject.object_type.in_(["intrusion-set", "campaign", "malware", "tool"]),
        or_(AttackObject.name.ilike(pattern), AttackObject.description.ilike(pattern),
            AttackObject.external_id.ilike(pattern), AttackObject.aliases.ilike(pattern)),
    ).order_by(AttackObject.name).limit(limit)).all()
    return {
        "query": term, "generated_at": datetime.now(timezone.utc),
        "iocs": [_ioc_payload(row) for row in iocs],
        "events": [_event_payload(row) for row in events],
        "entities": [_entity_payload(row) for row in entities],
        "counts": {"iocs": len(iocs), "events": len(events), "entities": len(entities)},
        "limitations": [
            "Search matches stored text and identifiers; it does not establish a relationship or attribution.",
            "Actor and campaign results are published ATT&CK/TAXII framework objects unless separately linked by explicit evidence.",
        ],
    }


@router.get("/ioc/{ioc_id}")
def investigate_ioc(
    ioc_id: int,
    db: Session = Depends(get_db),
):
    row = db.get(IOC, ioc_id)
    if row is None:
        raise HTTPException(status_code=404, detail="IOC not found")
    observations = db.scalars(select(IOCSourceObservation).where(
        IOCSourceObservation.ioc_id == ioc_id
    ).order_by(IOCSourceObservation.observed_at.desc()).limit(100)).all()
    links = db.scalars(select(IntelligenceCorrelation).where(
        IntelligenceCorrelation.ioc_id == ioc_id
    ).order_by(IntelligenceCorrelation.confidence.desc(), IntelligenceCorrelation.created_at.desc())
      .limit(200)).all()
    event_ids = sorted({link.event_id for link in links if link.event_id})
    events = db.scalars(select(Event).where(Event.id.in_(event_ids)).order_by(
        Event.published_at.desc().nullslast(), Event.id.desc()
    )).all() if event_ids else []
    entity_ids = sorted({link.attack_object_id for link in links if link.attack_object_id})
    entities = db.scalars(select(AttackObject).where(AttackObject.id.in_(entity_ids))).all() if entity_ids else []
    event_by_id = {event.id: event for event in events}
    entity_by_id = {entity.id: entity for entity in entities}
    return {
        "generated_at": datetime.now(timezone.utc), "ioc": _ioc_payload(row),
        "observations": [{
            "source": item.source_name, "confidence": item.confidence,
            "first_seen": item.first_seen, "last_seen": item.last_seen,
            "observed_at": item.observed_at, "reference": item.reference,
            "metadata": item.metadata_json,
        } for item in observations],
        "correlations": [_correlation_payload(
            link, row, event_by_id.get(link.event_id), entity_by_id.get(link.attack_object_id)
        ) for link in links],
        "events": [_event_payload(event) for event in events],
        "entities": [_entity_payload(entity) for entity in entities],
        "assessment": "IOC reputation and confidence are source-derived scoring signals, not proof of malicious activity or actor ownership.",
    }


@router.get("/entity/{stix_id:path}")
def investigate_entity(
    stix_id: str,
    db: Session = Depends(get_db),
):
    entity = db.scalar(select(AttackObject).where(AttackObject.stix_id == stix_id))
    if entity is None:
        raise HTTPException(status_code=404, detail="ATT&CK/TAXII entity not found")
    relationships = db.scalars(select(AttackRelationship).where(
        AttackRelationship.revoked.is_(False),
        or_(AttackRelationship.source_ref == stix_id, AttackRelationship.target_ref == stix_id),
    ).order_by(AttackRelationship.modified_at.desc().nullslast()).limit(200)).all()
    related_refs = {stix_id}
    for rel in relationships:
        related_refs.add(rel.source_ref)
        related_refs.add(rel.target_ref)
    related = db.scalars(select(AttackObject).where(
        AttackObject.stix_id.in_(related_refs), AttackObject.stix_id != stix_id
    ).order_by(AttackObject.name).limit(200)).all()
    links = db.scalars(select(IntelligenceCorrelation).where(
        IntelligenceCorrelation.attack_object_id == entity.id
    ).order_by(IntelligenceCorrelation.confidence.desc()).limit(200)).all()
    event_ids = sorted({link.event_id for link in links if link.event_id})
    ioc_ids = sorted({link.ioc_id for link in links if link.ioc_id})
    events = db.scalars(select(Event).where(Event.id.in_(event_ids)).order_by(
        Event.published_at.desc().nullslast(), Event.id.desc()
    )).all() if event_ids else []
    iocs = db.scalars(select(IOC).where(IOC.id.in_(ioc_ids)).order_by(
        IOC.reputation_score.desc().nullslast()
    )).all() if ioc_ids else []
    event_by_id = {event.id: event for event in events}
    ioc_by_id = {ioc.id: ioc for ioc in iocs}
    return {
        "generated_at": datetime.now(timezone.utc), "entity": _entity_payload(entity),
        "documented_relationships": [{
            "stix_id": rel.stix_id, "source_ref": rel.source_ref,
            "target_ref": rel.target_ref, "relationship": rel.relationship_type,
            "description": rel.description, "modified_at": rel.modified_at,
            "source": "ATT&CK/TAXII STIX relationship",
        } for rel in relationships],
        "related_entities": [_entity_payload(item) for item in related],
        "correlations": [_correlation_payload(
            link, ioc_by_id.get(link.ioc_id), event_by_id.get(link.event_id), entity
        ) for link in links],
        "events": [_event_payload(event) for event in events],
        "iocs": [_ioc_payload(ioc) for ioc in iocs],
        "assessment": "Framework relationships are published knowledge. CyberPulse correlations are separate telemetry links; neither alone proves attribution or campaign participation.",
    }


@router.get("/timeline")
def investigation_timeline(
    q: str | None = Query(None, max_length=160),
    ioc_id: int | None = Query(None, ge=1),
    stix_id: str | None = Query(None, max_length=160),
    limit: int = Query(100, ge=1, le=300),
    db: Session = Depends(get_db),
):
    """Evidence timeline composed from source events, IOC observations and STIX relationships."""
    if not any((q and q.strip(), ioc_id, stix_id)):
        raise HTTPException(status_code=422, detail="Provide q, ioc_id or stix_id to scope the timeline")
    events = []
    observations = []
    framework_relationships = []
    if ioc_id:
        if db.get(IOC, ioc_id) is None:
            raise HTTPException(status_code=404, detail="IOC not found")
        links = db.scalars(select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.ioc_id == ioc_id
        ).limit(500)).all()
        event_ids = sorted({link.event_id for link in links if link.event_id})
        if event_ids:
            events = db.scalars(select(Event).where(Event.id.in_(event_ids)).order_by(
                Event.published_at.desc().nullslast(), Event.id.desc()
            ).limit(limit)).all()
        observations = db.scalars(select(IOCSourceObservation).where(
            IOCSourceObservation.ioc_id == ioc_id
        ).order_by(IOCSourceObservation.observed_at.desc()).limit(limit)).all()
    elif stix_id:
        entity = db.scalar(select(AttackObject).where(AttackObject.stix_id == stix_id))
        if entity is None:
            raise HTTPException(status_code=404, detail="ATT&CK/TAXII entity not found")
        links = db.scalars(select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.attack_object_id == entity.id
        ).limit(500)).all()
        framework_relationships = db.scalars(select(AttackRelationship).where(
            AttackRelationship.revoked.is_(False),
            or_(AttackRelationship.source_ref == stix_id, AttackRelationship.target_ref == stix_id),
        ).order_by(AttackRelationship.modified_at.desc().nullslast()).limit(limit)).all()
        event_ids = sorted({link.event_id for link in links if link.event_id})
        ioc_ids = sorted({link.ioc_id for link in links if link.ioc_id})
        if event_ids:
            events = db.scalars(select(Event).where(Event.id.in_(event_ids)).order_by(
                Event.published_at.desc().nullslast(), Event.id.desc()
            ).limit(limit)).all()
        if ioc_ids:
            observations = db.scalars(select(IOCSourceObservation).where(
                IOCSourceObservation.ioc_id.in_(ioc_ids)
            ).order_by(IOCSourceObservation.observed_at.desc()).limit(limit)).all()
    else:
        term = q.strip().replace("%", "").replace("_", " ")
        if len(term) < 2:
            raise HTTPException(status_code=422, detail="Search term must contain at least two non-wildcard characters")
        pattern = f"%{term}%"
        direct_event_ids = db.scalars(select(Event.id).where(or_(
            Event.title.ilike(pattern), Event.summary.ilike(pattern), Event.external_id.ilike(pattern)
        )).order_by(Event.published_at.desc().nullslast(), Event.id.desc()).limit(limit)).all()
        direct_ioc_ids = db.scalars(select(IOC.id).where(or_(
            IOC.ioc_value.ilike(pattern), IOC.malware.ilike(pattern)
        )).limit(300)).all()
        matched_entities = db.scalars(select(AttackObject).where(
            AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
            or_(AttackObject.name.ilike(pattern), AttackObject.description.ilike(pattern),
                AttackObject.external_id.ilike(pattern), AttackObject.aliases.ilike(pattern)),
        ).limit(100)).all()
        matched_entity_ids = [item.id for item in matched_entities]
        matched_entity_refs = [item.stix_id for item in matched_entities]
        if matched_entity_ids:
            links = db.scalars(select(IntelligenceCorrelation).where(
                IntelligenceCorrelation.attack_object_id.in_(matched_entity_ids)
            ).limit(500)).all()
            direct_ioc_ids = list(set(direct_ioc_ids) | {
                link.ioc_id for link in links if link.ioc_id
            })
            direct_event_ids = list(set(direct_event_ids) | {
                link.event_id for link in links if link.event_id
            })
        if matched_entity_refs:
            framework_relationships = db.scalars(select(AttackRelationship).where(
                AttackRelationship.revoked.is_(False),
                or_(AttackRelationship.source_ref.in_(matched_entity_refs),
                    AttackRelationship.target_ref.in_(matched_entity_refs)),
            ).order_by(AttackRelationship.modified_at.desc().nullslast()).limit(300)).all()
        if direct_event_ids:
            events = db.scalars(select(Event).where(Event.id.in_(direct_event_ids)).order_by(
                Event.published_at.desc().nullslast(), Event.id.desc()
            ).limit(limit)).all()
        if direct_ioc_ids:
            observations = db.scalars(select(IOCSourceObservation).where(
                IOCSourceObservation.ioc_id.in_(direct_ioc_ids)
            ).order_by(IOCSourceObservation.observed_at.desc()).limit(limit)).all()
    items = [{
        "timestamp": event.published_at or event.collected_at, "kind": "event",
        "title": event.title, "detail": (event.summary or "")[:1000],
        "source": event.source_name, "url": event.url, "event_id": event.id,
        "ioc_id": None, "confidence": None,
    } for event in events]
    ioc_map = {}
    if observations:
        ids = sorted({item.ioc_id for item in observations})
        ioc_map = {item.id: item for item in db.scalars(select(IOC).where(IOC.id.in_(ids))).all()}
    items.extend({
        "timestamp": item.observed_at, "kind": "ioc_observation",
        "title": f"IOC observed by {item.source_name}",
        "detail": f"Indicator: {ioc_map[item.ioc_id].ioc_value}" if item.ioc_id in ioc_map else "Indicator observation",
        "source": item.source_name, "url": item.reference, "event_id": None,
        "ioc_id": item.ioc_id, "confidence": item.confidence,
    } for item in observations)
    items.extend({
        "timestamp": rel.modified_at, "kind": "stix_relationship",
        "title": f"Published framework relationship: {rel.relationship_type}",
        "detail": f"{rel.source_ref} -> {rel.target_ref}. {rel.description or ''}".strip(),
        "source": "MITRE ATT&CK / TAXII STIX", "url": None,
        "event_id": None, "ioc_id": None, "confidence": None,
    } for rel in framework_relationships)
    items.sort(key=_timeline_sort_key, reverse=True)
    return {
        "query": q, "ioc_id": ioc_id, "stix_id": stix_id,
        "generated_at": datetime.now(timezone.utc), "total": len(items),
        "items": items[:limit],
        "note": "Timeline entries are source observations and published events. Temporal proximity does not establish causality.",
    }


@router.get("/report")
def investigation_report(
    q: str = Query(..., min_length=2, max_length=160),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Generate a bounded, source-backed investigation report payload without persisting it."""
    search = investigation_search(q=q, limit=limit, db=db)
    timeline = investigation_timeline(q=q, limit=min(100, limit * 2), db=db)
    return {
        "title": f"CyberPulse investigation: {q.strip()}",
        "generated_at": datetime.now(timezone.utc),
        "query": q.strip(), "scope": "Stored CyberPulse public CTI and explicit evidence links",
        "findings": search, "timeline": timeline,
        "conclusion": "This report summarizes collected evidence only. It does not assert an incident, compromise, actor attribution, or causal relationship.",
    }
