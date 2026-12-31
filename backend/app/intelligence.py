"""Read-only intelligence aggregation APIs for CyberPulse.

The endpoints deliberately expose source-backed observations separately from heuristic
associations. No actor attribution or attack-chain certainty is inferred.
"""
import json
import re
import os
from collections import Counter
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Event, IOC, IOCSourceObservation, AttackObject, AttackRelationship, IntelligenceCorrelation, CollectorRun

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
        score += min(10.0, max(0.0, float(event.cvss_score))) * 10 * 0.50
        weight += 0.50
    if event.epss_score is not None:
        score += min(1.0, max(0.0, float(event.epss_score))) * 100 * 0.25
        weight += 0.25
    source = (event.source_name or "").casefold()
    is_kev = "cisa kev" in source
    has_public_exploit = "exploit-db" in source
    if is_kev:
        score += 100 * 0.15
        weight += 0.15
    if has_public_exploit:
        score += 75 * 0.10
        weight += 0.10
    return {"score": round(score / weight, 1) if weight else None,
            "coverage": round(weight * 100), "kev": is_kev,
            "public_exploit_reference": has_public_exploit,
            "method": "CVSS 50%, EPSS 25%, CISA KEV 15%, public Exploit-DB reference 10% (reference signal capped at 75/100); normalized over available inputs"}



def stix_time(value):
    if not value:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def stix_indicator_pattern(ioc):
    value = (ioc.ioc_value or "").replace("\\", "\\\\").replace("'", "\\'")
    kind = (ioc.ioc_type or "").lower()
    if kind == "ipv4":
        return "[ipv4-addr:value = '" + value + "']"
    if kind == "ipv6":
        return "[ipv6-addr:value = '" + value + "']"
    if kind == "ip":
        import ipaddress
        try:
            address = ipaddress.ip_address(ioc.ioc_value)
            field = "ipv4-addr" if address.version == 4 else "ipv6-addr"
            return "[" + field + ":value = '" + value + "']"
        except ValueError:
            return None
    if kind == "domain":
        return "[domain-name:value = '" + value + "']"
    if kind == "url":
        return "[url:value = '" + value + "']"
    if kind in {"md5", "sha1", "sha256", "hash"}:
        algorithm = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}.get(kind)
        if not algorithm:
            algorithm = "SHA-256" if len(value) == 64 else "SHA-1" if len(value) == 40 else "MD5" if len(value) == 32 else None
        return "[file:hashes.'" + algorithm + "' = '" + value + "']" if algorithm else None
    return None


@router.get("/data-quality")
def intelligence_data_quality(db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=90)
    event_count = db.scalar(select(func.count(Event.id))) or 0
    ioc_count = db.scalar(select(func.count(IOC.id))) or 0
    correlation_count = db.scalar(select(func.count(IntelligenceCorrelation.id))) or 0
    checks = {
        "events_missing_published_at": db.scalar(select(func.count(Event.id)).where(
            Event.published_at.is_(None))) or 0,
        "events_missing_external_id": db.scalar(select(func.count(Event.id)).where(
            Event.category == "vulnerability", Event.external_id.is_(None))) or 0,
        "events_missing_url": db.scalar(select(func.count(Event.id)).where(
            or_(Event.url.is_(None), Event.url == ""))) or 0,
        "iocs_missing_observation_date": db.scalar(select(func.count(IOC.id)).where(
            IOC.last_seen.is_(None), IOC.first_seen.is_(None), IOC.updated_at.is_(None))) or 0,
        "iocs_older_than_90_days": db.scalar(select(func.count(IOC.id)).where(
            func.coalesce(IOC.last_seen, IOC.first_seen, IOC.updated_at) < cutoff)) or 0,
        "iocs_missing_reputation_score": db.scalar(select(func.count(IOC.id)).where(
            IOC.reputation_score.is_(None))) or 0,
        "iocs_out_of_range_reputation_score": db.scalar(select(func.count(IOC.id)).where(
            or_(IOC.reputation_score < 0, IOC.reputation_score > 100))) or 0,
    }
    observation_count = db.scalar(select(func.count(IOCSourceObservation.id))) or 0
    observed_ioc_ids = set(db.scalars(select(IOCSourceObservation.ioc_id).distinct()).all())
    checks["ioc_source_observations"] = observation_count
    checks["iocs_without_source_observation"] = max(0, ioc_count - len(observed_ioc_ids))
    ioc_rows = db.scalars(select(IOC)).all()
    unassessed_sources = 0
    malformed_scoring_evidence = 0
    for item in ioc_rows:
        try:
            evidence = json.loads(item.scoring_evidence or "{}")
            if evidence.get("unknown_sources"):
                unassessed_sources += 1
        except (TypeError, ValueError, AttributeError):
            malformed_scoring_evidence += 1
    checks["iocs_with_unassessed_sources"] = unassessed_sources
    checks["iocs_with_malformed_scoring_evidence"] = malformed_scoring_evidence
    ioc_ids = set(db.scalars(select(IOC.id)).all())
    event_ids = set(db.scalars(select(Event.id)).all())
    attack_ids = set(db.scalars(select(AttackObject.id)).all())
    correlations = db.scalars(select(IntelligenceCorrelation)).all()
    checks["correlations_with_missing_references"] = sum(1 for row in correlations
        if (row.ioc_id and row.ioc_id not in ioc_ids)
        or (row.event_id and row.event_id not in event_ids)
        or (row.attack_object_id and row.attack_object_id not in attack_ids))
    runs = db.scalars(select(CollectorRun).order_by(CollectorRun.started_at.desc()).limit(500)).all()
    source_status = {}
    for run in runs:
        if run.source_name not in source_status:
            source_status[run.source_name] = {"status": run.status,
                "started_at": stix_time(run.started_at), "finished_at": stix_time(run.finished_at),
                "error": (run.error or "")[:500]}
    return {"generated_at": now, "counts": {"events": event_count, "iocs": ioc_count,
        "attack_objects": db.scalar(select(func.count(AttackObject.id))) or 0,
        "correlations": correlation_count},
        "ioc_scoring": {
            "scored": max(0, ioc_count - checks["iocs_missing_reputation_score"]),
            "coverage_percent": round(100 * (ioc_count - checks["iocs_missing_reputation_score"]) / ioc_count, 1) if ioc_count else None,
            "with_unassessed_sources": unassessed_sources,
            "malformed_evidence": malformed_scoring_evidence,
        },
        "checks": checks, "sources": source_status,
        "notes": ["Missing timestamps and identifiers reflect source coverage, not necessarily invalid records.",
            "IOC age is measured from last_seen, then first_seen, then updated_at.",
            "IOC source reliability coverage distinguishes known feed ratings from provisional neutral values.",
            "Correlation checks detect missing referenced rows; they do not validate semantic correctness."]}


@router.get("/stix/bundle")
def export_stix_bundle(limit: int = Query(1000, ge=1, le=5000),
                       db: Session = Depends(get_db)):
    """Export a STIX 2.1 bundle containing supported IOC indicators and ATT&CK SDO/SROs."""
    objects = []
    included_ids = set()
    for item in db.scalars(select(AttackObject).where(
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
        AttackObject.object_type.notin_(["x-mitre-tactic", "x-mitre-matrix"])
    ).order_by(AttackObject.object_type, AttackObject.name).limit(limit)).all():
        data = {"type": item.object_type, "spec_version": "2.1", "id": item.stix_id,
            "created": stix_time(item.modified_at) or stix_time(datetime.now(timezone.utc)),
            "modified": stix_time(item.modified_at) or stix_time(datetime.now(timezone.utc)),
            "name": item.name}
        if item.description:
            data["description"] = item.description[:50000]
        if item.object_type in {"malware", "tool", "intrusion-set", "campaign"}:
            aliases = safe_json(item.aliases)
            if aliases:
                data["aliases"] = aliases
        if item.object_type == "attack-pattern":
            refs = []
            if item.external_id:
                refs.append({"source_name": "mitre-attack", "external_id": item.external_id,
                    "url": item.url or "https://attack.mitre.org/"})
            if refs:
                data["external_references"] = refs
            phases = safe_json(item.kill_chain_phases)
            if phases:
                data["kill_chain_phases"] = [{"kill_chain_name": "mitre-attack",
                    "phase_name": x} for x in phases]
        if item.object_type in {"malware", "tool"}:
            platforms = safe_json(item.platforms)
            if platforms:
                data["x_mitre_platforms"] = platforms
        objects.append(data)
        included_ids.add(item.stix_id)
    for rel in db.scalars(select(AttackRelationship).where(
        AttackRelationship.revoked.is_(False)).limit(limit * 3)).all():
        if rel.source_ref not in included_ids or rel.target_ref not in included_ids:
            continue
        data = {"type": "relationship", "spec_version": "2.1", "id": rel.stix_id,
            "relationship_type": rel.relationship_type, "source_ref": rel.source_ref,
            "target_ref": rel.target_ref,
            "created": stix_time(rel.modified_at) or stix_time(datetime.now(timezone.utc)),
            "modified": stix_time(rel.modified_at) or stix_time(datetime.now(timezone.utc))}
        if rel.description:
            data["description"] = rel.description[:10000]
        objects.append(data)
    for item in db.scalars(select(IOC).order_by(IOC.updated_at.desc()).limit(limit)).all():
        pattern = stix_indicator_pattern(item)
        if not pattern:
            continue
        identifier = __import__("uuid").uuid5(__import__("uuid").NAMESPACE_URL,
            "cyberpulse:ioc:" + str(item.ioc_type) + ":" + str(item.ioc_value))
        created = stix_time(item.created_at) or stix_time(datetime.now(timezone.utc))
        modified = stix_time(item.updated_at) or created
        indicator = {"type": "indicator", "spec_version": "2.1",
            "id": "indicator--" + str(identifier), "created": created, "modified": modified,
            "name": (item.malware or item.threat_type or item.ioc_type or "CyberPulse indicator")[:240],
            "pattern": pattern, "pattern_type": "stix", "valid_from": stix_time(item.first_seen) or created,
            "labels": [str(item.threat_type or "malicious-activity")[:80]],
            "confidence": max(0, min(100, int(item.confidence if item.confidence is not None else 50)))}
        if item.reference:
            indicator["external_references"] = [{"source_name": item.source_name or "CyberPulse",
                "url": item.reference}]
        objects.append(indicator)
    return {"type": "bundle", "id": "bundle--" + str(__import__("uuid").uuid4()),
        "objects": objects, "x_cyberpulse_export": {"format": "STIX 2.1",
        "scope": "ATT&CK objects, relationships and supported IOC indicators",
        "note": "Events are not exported as STIX incident claims; IOC indicators are generated from supported observable types."}}



@router.get("/analyst")
def intelligence_analyst(query: str = Query(..., min_length=3, max_length=200),
                         db: Session = Depends(get_db)):
    """Evidence-grounded analyst brief; optional OpenAI-compatible local/remote model."""
    term=query.strip()
    pattern="%"+term+"%"
    events=db.scalars(select(Event).where(or_(Event.title.ilike(pattern),
        Event.summary.ilike(pattern),Event.external_id.ilike(pattern))).order_by(
        Event.published_at.desc().nullslast()).limit(15)).all()
    indicators=db.scalars(select(IOC).where(or_(IOC.ioc_value.ilike(pattern),
        IOC.malware.ilike(pattern),IOC.tags.ilike(pattern))).order_by(
        IOC.reputation_score.desc().nullslast()).limit(20)).all()
    attacks=db.scalars(select(AttackObject).where(or_(AttackObject.name.ilike(pattern),
        AttackObject.external_id.ilike(pattern),AttackObject.aliases.ilike(pattern))).limit(15)).all()
    correlations=db.scalars(select(IntelligenceCorrelation).where(
        IntelligenceCorrelation.evidence.ilike(pattern)).order_by(
        IntelligenceCorrelation.confidence.desc()).limit(20)).all()
    evidence={
        "events":[{"id":x.id,"title":x.title,"source":x.source_name,"url":x.url,
            "published_at":stix_time(x.published_at),"cvss":x.cvss_score,"epss":x.epss_score,
            "kev":"CISA KEV" in (x.source_name or "")} for x in events],
        "iocs":[{"id":x.id,"value":x.ioc_value,"type":x.ioc_type,"malware":x.malware,
            "source":x.source_name,"reputation":x.reputation_score,"confidence":x.confidence_score,
            "last_seen":stix_time(x.last_seen),"reference":x.reference} for x in indicators],
        "attack_objects":[{"id":x.id,"stix_id":x.stix_id,"type":x.object_type,
            "name":x.name,"external_id":x.external_id,"url":x.url} for x in attacks],
        "correlations":[{"id":x.id,"type":x.correlation_type,"confidence":x.confidence,
            "evidence":safe_json(x.evidence,{})} for x in correlations]}
    facts_count=sum(len(v) for v in evidence.values())
    if not facts_count:
        return {"query":term,"analysis":"Non ho trovato evidenze corrispondenti nei dati attualmente raccolti da CyberPulse.",
            "method":"evidence-only","model":None,"evidence":evidence,
            "caveats":["L'assenza di risultati non dimostra l'assenza della minaccia."]}
    analysis_parts=[]
    if events:analysis_parts.append(str(len(events))+" eventi corrispondenti; "+str(sum(1 for x in events if "CISA KEV" in (x.source_name or "")))+" record con fonte CISA KEV.")
    if indicators:analysis_parts.append(str(len(indicators))+" IOC corrispondenti; "+str(sum(1 for x in indicators if (x.reputation_score or 0)>=80))+" con reputation score almeno 80.")
    if attacks:analysis_parts.append(str(len(attacks))+" oggetti ATT&CK corrispondenti.")
    if correlations:analysis_parts.append(str(len(correlations))+" correlazioni con evidenza testuale corrispondente.")
    analysis="Sintesi basata sui dati: "+" ".join(analysis_parts)
    model_used=None
    enabled=os.getenv("AI_ANALYST_ENABLED","false").lower()=="true"
    base=os.getenv("AI_ANALYST_BASE_URL","").strip().rstrip("/")
    model=os.getenv("AI_ANALYST_MODEL","").strip()
    if enabled and base and model:
        import urllib.request
        api_key=os.getenv("AI_ANALYST_API_KEY","").strip()
        payload={"model":model,"temperature":0.1,"messages":[
            {"role":"system","content":"Sei l'analista CTI di CyberPulse. Usa esclusivamente le evidenze JSON fornite. Distingui fatti, inferenze e lacune. Non attribuire attori, non dichiarare compromissioni o causalità senza prova. Cita gli ID delle evidenze CyberPulse nel testo. Se non supportato, dichiaralo. Rispondi in italiano con sezioni: Valutazione, Evidenze, Lacune, Prossimi controlli."},
            {"role":"user","content":"Query investigativa: "+term+"\\nEvidenze raccolte:\\n"+json.dumps(evidence,ensure_ascii=False)[:24000]}]}
        headers={"Content-Type":"application/json"}
        if api_key:headers["Authorization"]="Bearer "+api_key
        request=urllib.request.Request(base+"/chat/completions",data=json.dumps(payload).encode(),
            headers=headers,method="POST")
        try:
            with urllib.request.urlopen(request,timeout=int(os.getenv("AI_ANALYST_TIMEOUT_SECONDS","45"))) as response:
                result=json.loads(response.read().decode())
            generated=result.get("choices",[{}])[0].get("message",{}).get("content")
            if generated:
                analysis=generated
                model_used=model
        except Exception as exc:
            analysis += " Il modello AI non è raggiungibile; viene restituita la sintesi basata sulle evidenze. I dettagli tecnici sono disponibili esclusivamente nei log operativi protetti."
    return {"query":term,"analysis":analysis,"method":"openai-compatible" if model_used else "evidence-only",
        "model":model_used,"evidence":evidence,
        "caveats":["Le correlazioni e i punteggi sono indicatori euristici, non probabilità.",
            "Le relazioni ATT&CK descrivono conoscenza del framework e non attribuiscono un incidente.",
            "La copertura dipende dalle fonti configurate e dai dati effettivamente raccolti."]}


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
        technique_ids = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", event_text, re.IGNORECASE))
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


@router.get("/source-reliability")
def source_reliability(window_days: int = Query(30, ge=1, le=180),
                       db: Session = Depends(get_db)):
    """Summarize observed collector execution health; not a feed-truth or quality verdict."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=window_days)
    runs = db.scalars(select(CollectorRun).where(
        CollectorRun.started_at >= cutoff
    ).order_by(CollectorRun.started_at.desc()).limit(5000)).all()
    grouped = {}
    for run in runs:
        name = (run.source_name or "Unknown source").strip() or "Unknown source"
        item = grouped.setdefault(name, {
            "runs": 0, "successes": 0, "failures": 0, "skipped": 0,
            "durations": [], "items_before": 0, "items_after": 0,
            "latest_started_at": None, "latest_finished_at": None,
            "latest_status": None, "latest_error": None,
        })
        item["runs"] += 1
        status = (run.status or "unknown").casefold()
        if status in {"success", "succeeded", "completed"}:
            item["successes"] += 1
        elif status in {"failed", "error"}:
            item["failures"] += 1
        elif status in {"skipped", "disabled"}:
            item["skipped"] += 1
        if run.started_at and run.finished_at:
            start = run.started_at if run.started_at.tzinfo else run.started_at.replace(tzinfo=timezone.utc)
            finish = run.finished_at if run.finished_at.tzinfo else run.finished_at.replace(tzinfo=timezone.utc)
            seconds = (finish - start).total_seconds()
            if 0 <= seconds <= 86400:
                item["durations"].append(seconds)
        item["items_before"] += max(0, int(run.items_before or 0))
        item["items_after"] += max(0, int(run.items_after or 0))
        if item["latest_started_at"] is None:
            item["latest_started_at"] = stix_time(run.started_at)
            item["latest_finished_at"] = stix_time(run.finished_at)
            item["latest_status"] = run.status
            item["latest_error"] = (run.error or "")[:500] or None
    sources = []
    for name, item in grouped.items():
        attempted = item["successes"] + item["failures"]
        durations = sorted(item["durations"])
        median_duration = None
        if durations:
            mid = len(durations) // 2
            median_duration = round(durations[mid] if len(durations) % 2 else
                                    (durations[mid - 1] + durations[mid]) / 2, 2)
        sources.append({
            "source": name, "runs": item["runs"],
            "successes": item["successes"], "failures": item["failures"],
            "skipped": item["skipped"],
            "success_rate_percent": round(100 * item["successes"] / attempted, 1) if attempted else None,
            "median_duration_seconds": median_duration,
            "items_before_total": item["items_before"],
            "items_after_total": item["items_after"],
            "latest_started_at": item["latest_started_at"],
            "latest_finished_at": item["latest_finished_at"],
            "latest_status": item["latest_status"],
            "latest_error": item["latest_error"],
            "assessment": "observed_execution_only",
        })
    sources.sort(key=lambda x: (
        x["success_rate_percent"] is None,
        x["success_rate_percent"] if x["success_rate_percent"] is not None else 0,
        x["source"].casefold()
    ))
    return {
        "generated_at": now, "window_days": window_days,
        "runs_analyzed": len(runs), "scan_cap": 5000,
        "scan_cap_reached": len(runs) == 5000,
        "sources": sources,
        "method": "Success rate uses completed success/failed runs only; skipped runs are excluded. Median duration uses valid non-negative run durations.",
        "limitations": [
            "Collector execution health is not a measure of source accuracy, completeness, timeliness or maliciousness.",
            "A source with no recent run is absent from this observed-run report, not proven offline.",
            "Item counters are collector-reported run counters and are not deduplicated event totals."
        ]
    }


@router.get("/iocs/quality-review")
def ioc_quality_review(limit: int = Query(100, ge=1, le=200),
                       db: Session = Depends(get_db)):
    """Read-only queue of IOC records whose evidence warrants human review; never suppresses indicators."""
    now = datetime.now(timezone.utc)
    rows = db.scalars(select(IOC).order_by(
        IOC.updated_at.desc().nullslast(), IOC.id.desc()
    ).limit(5000)).all()
    candidates = []
    for item in rows:
        reasons = []
        confidence = item.confidence_score if item.confidence_score is not None else item.confidence
        if confidence is not None and float(confidence) < 30:
            reasons.append("low_feed_confidence")
        if item.reputation_score is None:
            reasons.append("missing_reputation_score")
        elif float(item.reputation_score) < 35:
            reasons.append("low_reputation_score")
        if int(item.source_count or 0) <= 1:
            reasons.append("single_source_observation")
        observed = item.last_seen or item.first_seen or item.updated_at
        if observed:
            observed = observed if observed.tzinfo else observed.replace(tzinfo=timezone.utc)
            age_days = max(0, (now - observed).total_seconds() / 86400)
            if age_days > 90:
                reasons.append("observation_older_than_90_days")
        else:
            age_days = None
            reasons.append("missing_observation_timestamp")
        if not reasons:
            continue
        candidates.append({
            "id": item.id, "ioc": item.ioc_value, "ioc_type": item.ioc_type,
            "source": item.source_name, "source_count": item.source_count or 0,
            "confidence": confidence, "reputation_score": item.reputation_score,
            "age_days": round(age_days, 1) if age_days is not None else None,
            "first_seen": stix_time(item.first_seen), "last_seen": stix_time(item.last_seen),
            "reasons": reasons, "disposition": "human_review_required",
        })
        if len(candidates) >= limit:
            break
    return {
        "generated_at": now, "items": candidates, "returned": len(candidates),
        "scan_cap": 5000, "scan_cap_reached": len(rows) == 5000,
        "method": "Deterministic evidence-quality flags; not a false-positive classifier.",
        "warning": "No IOC is suppressed, deleted, downgraded or marked false positive by this endpoint. Validate against source evidence before any operational exclusion."
    }
