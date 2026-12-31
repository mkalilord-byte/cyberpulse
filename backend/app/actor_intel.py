"""Threat actor profiles and conservative telemetry-backed attribution review.

ATT&CK relationships are framework context. Only stored CyberPulse correlations
that explicitly reference an intrusion-set AttackObject are considered direct
telemetry links, and their score is a review heuristic, never proof or probability.
"""
from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .campaign_attribution import assess_attribution_confidence
from .db import SessionLocal
from .models import AttackObject, AttackRelationship, Event, IOC, IntelligenceCorrelation

router = APIRouter(prefix="/api/actor-intel", tags=["Threat actor intelligence"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _json_list(value):
    import json
    try:
        decoded = json.loads(value or "[]")
        return decoded if isinstance(decoded, list) else []
    except (TypeError, ValueError):
        return []


def _when(value):
    if not value:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _assess_actor_telemetry(actor, correlations, events_by_id, iocs_by_id):
    """Build scorer input only from persisted rows explicitly tied to this actor."""
    actor_id = actor.stix_id
    nodes = {actor_id: {"id": actor_id, "kind": "actor", "name": actor.name}}
    edges, events, iocs, timeline = [], {}, {}, []

    for link in correlations:
        event = events_by_id.get(link.event_id) if link.event_id else None
        ioc = iocs_by_id.get(link.ioc_id) if link.ioc_id else None
        if not event and not ioc:
            continue
        if event:
            node_id = "event:" + str(event.id)
            nodes[node_id] = {"id": node_id,
                "kind": "vulnerability" if event.category == "vulnerability" else "event",
                "source": event.source_name or ""}
            edges.append({"id": "correlation:" + str(link.id) + ":event",
                "source": actor_id, "target": node_id, "confidence": link.confidence})
            events[event.id] = {
                "id": event.id, "title": event.title, "category": event.category,
                "source": event.source_name, "url": event.url,
                "published_at": event.published_at,
                "correlation_type": link.correlation_type,
                "correlation_confidence": link.confidence,
                "evidence": (link.evidence or "")[:1600],
            }
            observed = event.published_at or event.collected_at or link.created_at
            timeline.append({"kind": "event", "id": event.id, "label": event.title,
                "observed_at": _when(observed), "source": event.source_name, "url": event.url,
                "correlation_type": link.correlation_type, "confidence": link.confidence})
        if ioc:
            node_id = "ioc:" + str(ioc.id)
            source_names = ioc.source_name or ""
            nodes[node_id] = {"id": node_id, "kind": "ioc", "source": source_names}
            edges.append({"id": "correlation:" + str(link.id) + ":ioc",
                "source": actor_id, "target": node_id, "confidence": link.confidence})
            iocs[ioc.id] = {
                "id": ioc.id, "value": ioc.ioc_value, "type": ioc.ioc_type,
                "malware": ioc.malware, "source": ioc.source_name,
                "reputation": ioc.reputation_score, "confidence": ioc.confidence,
                "first_seen": ioc.first_seen, "last_seen": ioc.last_seen,
                "reference": ioc.reference, "correlation_type": link.correlation_type,
                "correlation_confidence": link.confidence,
                "evidence": (link.evidence or "")[:1600],
            }
            observed = ioc.last_seen or ioc.first_seen or link.created_at
            timeline.append({"kind": "ioc", "id": ioc.id, "label": ioc.ioc_value,
                "observed_at": _when(observed), "source": ioc.source_name,
                "url": ioc.reference, "correlation_type": link.correlation_type,
                "confidence": link.confidence})

    assessment = assess_attribution_confidence(
        {"id": actor_id}, edges, nodes
    )
    timeline.sort(key=lambda item: item["observed_at"] or "", reverse=True)
    return assessment, list(events.values()), list(iocs.values()), timeline


def _actor_profile(actor, relationships, objects_by_ref, correlations,
                   events_by_id, iocs_by_id):
    related = []
    for rel in relationships:
        other_ref = rel.target_ref if rel.source_ref == actor.stix_id else rel.source_ref
        other = objects_by_ref.get(other_ref)
        if not other:
            continue
        related.append({
            "stix_id": other.stix_id, "name": other.name,
            "type": other.object_type, "external_id": other.external_id,
            "url": other.url, "relationship": rel.relationship_type,
            "modified_at": other.modified_at,
            "source": "MITRE ATT&CK STIX framework relationship",
        })
    related.sort(key=lambda item: (item["type"], item["name"].casefold(), item["relationship"]))
    assessment, events, iocs, timeline = _assess_actor_telemetry(
        actor, correlations, events_by_id, iocs_by_id
    )
    all_dates = [row["observed_at"] for row in timeline if row["observed_at"]]
    groups = {
        "campaigns": [item for item in related if item["type"] == "campaign"],
        "malware": [item for item in related if item["type"] == "malware"],
        "tools": [item for item in related if item["type"] == "tool"],
        "techniques": [item for item in related if item["type"] == "attack-pattern"],
        "other": [item for item in related if item["type"] not in
                  {"campaign", "malware", "tool", "attack-pattern"}],
    }
    return {
        "stix_id": actor.stix_id, "external_id": actor.external_id,
        "name": actor.name, "description": (actor.description or "")[:5000],
        "aliases": _json_list(actor.aliases), "url": actor.url,
        "modified_at": actor.modified_at,
        "source_version": actor.source_version,
        "framework_context": groups,
        "documented_relationships": related[:200],
        "telemetry": {
            "event_count": len(events), "ioc_count": len(iocs),
            "correlation_count": len(events) + len(iocs),
            "events": sorted(events, key=lambda row: row["published_at"] or "", reverse=True)[:50],
            "iocs": sorted(iocs, key=lambda row: row["last_seen"] or row["first_seen"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)[:50],
        },
        "attribution_assessment": assessment,
        "activity": {
            "first_observed": min(all_dates) if all_dates else None,
            "last_observed": max(all_dates) if all_dates else None,
            "timeline": timeline[:100],
        },
        "interpretation": (
            "ATT&CK describes publicly documented actor knowledge. Stored direct correlations are presented "
            "as leads for analyst review only; they do not prove that this actor operated an observed incident."
        ),
        "limitations": [
            "ATT&CK uses, attributed-to and campaign relationships are framework context, not incident attribution.",
            "Only persisted CyberPulse correlations that explicitly reference this intrusion-set record enter the review heuristic.",
            "A correlation can be incomplete, mistaken or inherited from a source; confidence is not a probability.",
            "Shared infrastructure, malware labels and temporal overlap alone do not establish actor ownership.",
            "No direct telemetry link means unassessed in the current dataset, not evidence of absence.",
        ],
    }


def _load_profiles(db, q="", limit=100, offset=0):
    actors = db.scalars(select(AttackObject).where(
        AttackObject.object_type == "intrusion-set",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
    ).order_by(AttackObject.name).limit(2000)).all()
    if not actors:
        return []
    actor_db_ids = [actor.id for actor in actors]
    actor_refs = [actor.stix_id for actor in actors]
    relationships = db.scalars(select(AttackRelationship).where(
        AttackRelationship.revoked.is_(False),
        or_(AttackRelationship.source_ref.in_(actor_refs),
            AttackRelationship.target_ref.in_(actor_refs)),
    ).limit(30000)).all()
    related_refs = {ref for rel in relationships for ref in (rel.source_ref, rel.target_ref)}
    objects_by_ref = {
        item.stix_id: item for item in db.scalars(select(AttackObject).where(
            AttackObject.stix_id.in_(related_refs)
        )).all()
    } if related_refs else {}
    correlations = db.scalars(select(IntelligenceCorrelation).where(
        IntelligenceCorrelation.attack_object_id.in_(actor_db_ids)
    ).order_by(IntelligenceCorrelation.created_at.desc()).limit(30000)).all()
    event_ids = {row.event_id for row in correlations if row.event_id}
    ioc_ids = {row.ioc_id for row in correlations if row.ioc_id}
    events_by_id = {row.id: row for row in db.scalars(select(Event).where(
        Event.id.in_(event_ids))).all()} if event_ids else {}
    iocs_by_id = {row.id: row for row in db.scalars(select(IOC).where(
        IOC.id.in_(ioc_ids))).all()} if ioc_ids else {}
    rels_by_actor, correlations_by_actor = {}, {}
    for rel in relationships:
        for ref in (rel.source_ref, rel.target_ref):
            if ref in set(actor_refs):
                rels_by_actor.setdefault(ref, []).append(rel)
    actor_by_db_id = {actor.id: actor for actor in actors}
    for link in correlations:
        correlations_by_actor.setdefault(link.attack_object_id, []).append(link)

    profiles = []
    for actor in actors:
        profile = _actor_profile(
            actor, rels_by_actor.get(actor.stix_id, []), objects_by_ref,
            correlations_by_actor.get(actor.id, []), events_by_id, iocs_by_id
        )
        searchable = " ".join(
            [profile["name"], profile["external_id"] or "", profile["description"]]
            + profile["aliases"]
            + [row["name"] for row in profile["documented_relationships"]]
            + [row["title"] for row in profile["telemetry"]["events"]]
            + [row["value"] for row in profile["telemetry"]["iocs"]]
        ).casefold()
        if q and q.casefold() not in searchable:
            continue
        profiles.append(profile)
    return profiles


@router.get("/overview")
def actor_intelligence_overview(db: Session = Depends(get_db)):
    profiles = _load_profiles(db, limit=2000)
    levels = Counter(item["attribution_assessment"]["level"] for item in profiles)
    telemetry_linked = sum(item["attribution_assessment"]["assessed"] for item in profiles)
    return {
        "generated_at": datetime.now(timezone.utc),
        "actor_profiles": len(profiles),
        "telemetry_linked": telemetry_linked,
        "without_direct_telemetry": len(profiles) - telemetry_linked,
        "review_candidates": sum(levels[level] for level in
            ("strong_review_candidate", "moderate_review_candidate", "weak_review_candidate")),
        "levels": dict(levels),
        "method": "Profiles use active MITRE ATT&CK intrusion-set objects and direct persisted CyberPulse correlation rows.",
        "note": "Counts describe the locally ingested dataset, not global threat activity or confirmed attribution.",
    }


@router.get("/actors")
def list_actor_profiles(
    q: str = Query("", max_length=160),
    level: str = Query("all", pattern="^(all|strong_review_candidate|moderate_review_candidate|weak_review_candidate|insufficient_evidence|unassessed)$"),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    profiles = _load_profiles(db, q=q, limit=2000)
    if level != "all":
        profiles = [item for item in profiles if item["attribution_assessment"]["level"] == level]
    profiles.sort(key=lambda item: (
        item["attribution_assessment"]["score"] is not None,
        item["attribution_assessment"]["score"] or -1,
        item["telemetry"]["event_count"] + item["telemetry"]["ioc_count"],
        item["name"].casefold(),
    ), reverse=True)
    return {
        "generated_at": datetime.now(timezone.utc),
        "total": len(profiles),
        "items": [{
            "stix_id": item["stix_id"], "external_id": item["external_id"],
            "name": item["name"], "aliases": item["aliases"],
            "url": item["url"], "related_campaign_count": len(item["framework_context"]["campaigns"]),
            "malware_count": len(item["framework_context"]["malware"]),
            "tool_count": len(item["framework_context"]["tools"]),
            "technique_count": len(item["framework_context"]["techniques"]),
            "event_count": item["telemetry"]["event_count"],
            "ioc_count": item["telemetry"]["ioc_count"],
            "last_observed": item["activity"]["last_observed"],
            "attribution_assessment": item["attribution_assessment"],
        } for item in profiles[offset:offset + limit]],
        "method": "Actor profile ranking uses documented ATT&CK context counts and direct stored telemetry review evidence; contextual relationships do not increase attribution score.",
    }


@router.get("/actors/{actor_ref}")
def get_actor_profile(actor_ref: str, db: Session = Depends(get_db)):
    actor = db.scalar(select(AttackObject).where(
        AttackObject.object_type == "intrusion-set",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
        or_(AttackObject.stix_id == actor_ref, AttackObject.external_id == actor_ref)
    ))
    if not actor:
        raise HTTPException(status_code=404, detail="Threat actor profile not found in the ingested ATT&CK dataset")
    profiles = _load_profiles(db, q=actor.name, limit=2000)
    profile = next((item for item in profiles if item["stix_id"] == actor.stix_id), None)
    if not profile:
        raise HTTPException(status_code=404, detail="Threat actor profile could not be assembled")
    return profile
