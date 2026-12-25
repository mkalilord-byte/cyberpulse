"""Read-only intelligence aggregation APIs for CyberPulse.

The endpoints deliberately expose source-backed observations separately from heuristic
associations. No actor attribution or attack-chain certainty is inferred.
"""
import json
import re
from collections import Counter
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Event, IOC, AttackObject, AttackRelationship, IntelligenceCorrelation

router = APIRouter(prefix="/api/intelligence", tags=["intelligence"])
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact"]


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def safe_json(value, fallback=None):
    try:
        return json.loads(value or "[]")
    except (TypeError, ValueError):
        return fallback if fallback is not None else []


def event_cves(event):
    return sorted({x.upper() for x in CVE_RE.findall(" ".join(
        (event.title or "", event.summary or "", event.external_id or "")))})


def risk_priority(event):
    """Transparent prioritization index, not a probability or official severity."""
    score = 0.0
    weight = 0.0
    if event.cvss_score is not None:
        score += min(10.0, max(0.0, float(event.cvss_score))) * 10 * 0.40
        weight += 0.40
    if event.epss_score is not None:
        score += min(1.0, max(0.0, float(event.epss_score))) * 100 * 0.35
        weight += 0.35
    is_kev = "CISA KEV" in (event.source_name or "")
    if is_kev:
        score += 100 * 0.25
        weight += 0.25
    return {"score": round(score / weight, 1) if weight else None,
            "coverage": round(weight * 100), "kev": is_kev,
            "method": "CVSS 40%, EPSS 35%, CISA KEV 25%; normalized over available inputs"}


@router.get("/summary")
def intelligence_summary(db: Session = Depends(get_db)):
    malware = db.scalar(select(func.count(AttackObject.id)).where(
        AttackObject.object_type.in_(["malware", "tool"]), AttackObject.revoked.is_(False),
        AttackObject.deprecated.is_(False))) or 0
    campaigns = db.scalar(select(func.count(AttackObject.id)).where(
        AttackObject.object_type == "campaign", AttackObject.revoked.is_(False),
        AttackObject.deprecated.is_(False))) or 0
    vuln_events = db.scalars(select(Event).where(Event.category == "vulnerability")).all()
    cves = {cve for event in vuln_events for cve in event_cves(event)}
    malware_samples = db.scalar(select(func.count(IOC.id)).where(
        IOC.source_name.ilike("%MalwareBazaar%"))) or 0
    exploit_references = db.scalar(select(func.count(Event.id)).where(
        Event.source_name == "Exploit-DB", Event.category == "vulnerability")) or 0
    kev_entries = db.scalar(select(func.count(Event.id)).where(
        Event.source_name.ilike("%CISA KEV%"), Event.category == "vulnerability")) or 0
    return {"malware_families": malware, "campaigns": campaigns,
        "vulnerability_events": len(vuln_events), "unique_cves": len(cves),
        "ioc_count": db.scalar(select(func.count(IOC.id))) or 0,
        "malware_samples": malware_samples, "exploit_references": exploit_references,
        "kev_entries": kev_entries,
        "correlations": db.scalar(select(func.count(IntelligenceCorrelation.id))) or 0,
        "generated_at": datetime.now(timezone.utc)}


@router.get("/malware")
def malware_intelligence(q: str | None = Query(None, max_length=160),
                         limit: int = Query(100, ge=1, le=300),
                         offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(AttackObject).where(AttackObject.object_type.in_(["malware", "tool"]),
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))
    if q:
        pattern = f"%{q}%"
        stmt = stmt.where(or_(AttackObject.name.ilike(pattern),
            AttackObject.description.ilike(pattern), AttackObject.aliases.ilike(pattern),
            AttackObject.external_id.ilike(pattern)))
    rows = db.scalars(stmt.order_by(AttackObject.name).limit(limit).offset(offset)).all()
    result = []
    for obj in rows:
        aliases = safe_json(obj.aliases)
        terms = [obj.name] + [x for x in aliases if isinstance(x, str)]
        matches = []
        for term in terms:
            matches.extend(db.scalars(select(IOC).where(IOC.malware.ilike(term)).limit(200)).all())
        unique_iocs = {x.id: x for x in matches}
        correlations = db.scalars(select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.attack_object_id == obj.id).limit(300)).all()
        linked_ids = {x.ioc_id for x in correlations if x.ioc_id}
        linked_iocs = {x.id: x for x in db.scalars(select(IOC).where(IOC.id.in_(linked_ids))).all()} if linked_ids else {}
        all_iocs = {**unique_iocs, **linked_iocs}
        actors = []
        rels = db.scalars(select(AttackRelationship).where(AttackRelationship.revoked.is_(False),
            or_(AttackRelationship.source_ref == obj.stix_id,
                AttackRelationship.target_ref == obj.stix_id))).all()
        for rel in rels:
            other = rel.target_ref if rel.source_ref == obj.stix_id else rel.source_ref
            linked = db.scalar(select(AttackObject).where(AttackObject.stix_id == other))
            if linked and linked.object_type == "intrusion-set":
                actors.append({"name": linked.name, "external_id": linked.external_id,
                               "relationship": rel.relationship_type, "url": linked.url})
        result.append({"stix_id": obj.stix_id, "id": obj.external_id, "name": obj.name,
            "type": obj.object_type, "aliases": aliases, "description": obj.description,
            "url": obj.url, "modified_at": obj.modified_at, "ioc_count": len(all_iocs),
            "iocs": [{"id": x.id, "value": x.ioc_value, "type": x.ioc_type,
                "source": x.source_name, "reputation_score": x.reputation_score,
                "last_seen": x.last_seen, "reference": x.reference}
                for x in sorted(all_iocs.values(), key=lambda y: y.reputation_score or 0, reverse=True)[:30]],
            "actors": actors[:30], "correlation_count": len(correlations)})
    return result


@router.get("/campaigns")
def campaign_intelligence(q: str | None = Query(None, max_length=160),
                          limit: int = Query(100, ge=1, le=300),
                          offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(AttackObject).where(AttackObject.object_type == "campaign",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))
    if q:
        pattern = f"%{q}%"
        stmt = stmt.where(or_(AttackObject.name.ilike(pattern),
            AttackObject.description.ilike(pattern), AttackObject.external_id.ilike(pattern)))
    rows = db.scalars(stmt.order_by(AttackObject.modified_at.desc().nullslast(),
        AttackObject.name).limit(limit).offset(offset)).all()
    output = []
    for campaign in rows:
        rels = db.scalars(select(AttackRelationship).where(AttackRelationship.revoked.is_(False),
            or_(AttackRelationship.source_ref == campaign.stix_id,
                AttackRelationship.target_ref == campaign.stix_id))).all()
        related = []
        actor_ids = set()
        for rel in rels:
            other_ref = rel.target_ref if rel.source_ref == campaign.stix_id else rel.source_ref
            obj = db.scalar(select(AttackObject).where(AttackObject.stix_id == other_ref))
            if obj:
                related.append({"type": obj.object_type, "name": obj.name,
                    "external_id": obj.external_id, "url": obj.url,
                    "relationship": rel.relationship_type})
                if obj.object_type == "intrusion-set":
                    actor_ids.add(obj.id)
        corr_stmt = select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.attack_object_id == campaign.id)
        correlations = db.scalars(corr_stmt.limit(500)).all()
        event_ids = {x.event_id for x in correlations if x.event_id}
        events = db.scalars(select(Event).where(Event.id.in_(event_ids)).order_by(
            Event.published_at.desc().nullslast()).limit(30)).all() if event_ids else []
        output.append({"stix_id": campaign.stix_id, "id": campaign.external_id,
            "name": campaign.name, "description": campaign.description, "url": campaign.url,
            "modified_at": campaign.modified_at, "related_intelligence": related[:50],
            "events": [{"id": e.id, "title": e.title, "url": e.url,
                "source": e.source_name, "published_at": e.published_at} for e in events],
            "event_count": len(event_ids), "correlation_count": len(correlations),
            "actor_count": len(actor_ids)})
    return output


@router.get("/vulnerabilities")
def vulnerability_intelligence(q: str | None = Query(None, max_length=160),
                                priority: str | None = None,
                                limit: int = Query(100, ge=1, le=500),
                                offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(Event).where(Event.category == "vulnerability")
    if q:
        pattern = f"%{q}%"
        stmt = stmt.where(or_(Event.title.ilike(pattern), Event.summary.ilike(pattern),
                              Event.external_id.ilike(pattern)))
    rows = db.scalars(stmt.order_by(Event.published_at.desc().nullslast(),
        Event.id.desc()).limit(1000)).all()
    items = []
    for event in rows:
        cves = event_cves(event)
        if not cves and event.external_id and CVE_RE.fullmatch(event.external_id):
            cves = [event.external_id.upper()]
        assessment = risk_priority(event)
        if priority == "kev" and not assessment["kev"]:
            continue
        if priority in {"critical", "high"}:
            threshold = 90 if priority == "critical" else 70
            if assessment["score"] is None or assessment["score"] < threshold:
                continue
        items.append({"id": event.id, "title": event.title, "summary": event.summary,
            "url": event.url, "source": event.source_name, "published_at": event.published_at,
            "cves": cves, "cvss": event.cvss_score, "cvss_severity": event.cvss_severity,
            "epss": event.epss_score, "epss_percentile": event.epss_percentile,
            "priority": assessment})
    return {"total": len(items), "items": items[offset:offset+limit], "limit": limit,
            "offset": offset, "note": "Priority is a transparent heuristic over available CVSS, EPSS and KEV data; missing inputs reduce coverage."}


@router.get("/attack-chains")
def attack_chains(q: str | None = Query(None, max_length=160),
                  limit: int = Query(100, ge=1, le=300), db: Session = Depends(get_db)):
    """Evidence-backed event context. Tactic ordering is not incident chronology."""
    events = db.scalars(select(Event).order_by(Event.published_at.desc().nullslast()).limit(1000)).all()
    output = []
    for event in events:
        event_text = " ".join((event.title or "", event.summary or "", event.external_id or "", event.url or ""))
        cves = event_cves(event)
        if q and q.casefold() not in (event_text + " " + " ".join(cves)).casefold():
            continue
        correlations = db.scalars(select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.event_id == event.id).limit(500)).all()
        linked_objects = {}
        linked_iocs = {}
        for link in correlations:
            if link.attack_object_id:
                obj = db.get(AttackObject, link.attack_object_id)
                if obj and not obj.revoked and not obj.deprecated:
                    linked_objects[obj.id] = (obj, link)
            if link.ioc_id:
                indicator = db.get(IOC, link.ioc_id)
                if indicator:
                    linked_iocs[indicator.id] = indicator
        techniques = {}
        technique_conditions = [
            AttackObject.description.ilike("%" + cve + "%") for cve in cves
        ]
        technique_ids = set(re.findall(r"\\bT\\d{4}(?:\\.\\d{3})?\\b", event_text, re.IGNORECASE))
        technique_conditions.extend(AttackObject.external_id == tid for tid in technique_ids)
        if technique_conditions:
            candidates = db.scalars(select(AttackObject).where(
                AttackObject.object_type == "attack-pattern",
                AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
                or_(*technique_conditions)).limit(200)).all()
        else:
            candidates = []
        for obj in candidates:
            matched_cves = sorted(set(cves) & {x.upper() for x in CVE_RE.findall(obj.description or "")})
            matched_id = bool(obj.external_id and obj.external_id.upper() in technique_ids)
            if matched_cves or matched_id:
                techniques[obj.id] = {"id": obj.external_id, "name": obj.name, "url": obj.url,
                    "tactics": safe_json(obj.kill_chain_phases),
                    "evidence": ("Explicit ATT&CK technique ID in event" if matched_id else
                        "Explicit CVE overlap between event and ATT&CK technique description"),
                    "matched_cves": matched_cves, "confidence": "contextual"}
        for obj, link in linked_objects.values():
            if obj.object_type == "attack-pattern":
                techniques[obj.id] = {"id": obj.external_id, "name": obj.name, "url": obj.url,
                    "tactics": safe_json(obj.kill_chain_phases),
                    "evidence": "Existing intelligence correlation: " + link.correlation_type,
                    "matched_cves": cves, "confidence": "correlated"}
        technique_list = list(techniques.values())
        technique_list.sort(key=lambda x: min(
            [TACTIC_ORDER.index(t) for t in x["tactics"] if t in TACTIC_ORDER] or [99]))
        contextual = []
        for obj, link in linked_objects.values():
            if obj.object_type != "attack-pattern":
                contextual.append({"type": obj.object_type, "name": obj.name,
                    "external_id": obj.external_id, "url": obj.url,
                    "relationship": link.correlation_type, "confidence": link.confidence,
                    "evidence": link.evidence})
        output.append({"event_id": event.id, "event": event.title, "url": event.url,
            "source": event.source_name, "published_at": event.published_at, "cves": cves,
            "techniques": technique_list, "linked_intelligence": contextual[:50],
            "iocs": [{"id": x.id, "value": x.ioc_value, "type": x.ioc_type,
                "malware": x.malware, "source": x.source_name,
                "reputation_score": x.reputation_score, "reference": x.reference}
                for x in linked_iocs.values()],
            "sequence_semantics": "Techniques are ordered by ATT&CK tactic taxonomy, not observed timestamps. Correlations and contextual matches are evidence leads, not proof every step occurred in this incident."})
        if len(output) >= limit:
            break
    return output


@router.get("/timeline")
def intelligence_timeline(q: str | None = Query(None, max_length=160),
                          limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)):
    items = []
    events = db.scalars(select(Event).order_by(Event.published_at.desc().nullslast()).limit(limit)).all()
    for event in events:
        text_value = " ".join((event.title or "", event.summary or "", event.external_id or ""))
        if q and q.casefold() not in text_value.casefold():
            continue
        items.append({"kind": "event", "id": f"event:{event.id}", "title": event.title,
            "description": (event.summary or "")[:500], "timestamp": event.published_at or event.collected_at,
            "source": event.source_name, "url": event.url, "cves": event_cves(event)})
    iocs = db.scalars(select(IOC).order_by(IOC.last_seen.desc().nullslast()).limit(limit)).all()
    for ioc in iocs:
        label = " ".join((ioc.ioc_value or "", ioc.malware or "", ioc.threat_type or ""))
        if q and q.casefold() not in label.casefold():
            continue
        stamp = ioc.last_seen or ioc.first_seen or ioc.updated_at
        if stamp:
            items.append({"kind": "ioc", "id": f"ioc:{ioc.id}", "title": ioc.ioc_value,
                "description": f"{ioc.ioc_type} · {ioc.malware or ioc.threat_type}",
                "timestamp": stamp, "source": ioc.source_name, "url": ioc.reference, "cves": []})
    items.sort(key=lambda x: x["timestamp"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return {"items": items[:limit], "total": len(items),
        "note": "Timeline timestamps are source publication/observation times; they do not establish causal order."}
