"""Advanced exploit and malware intelligence built from persisted source evidence.

The API distinguishes public exploit references from confirmed known exploitation.
ATT&CK software relationships and IOC family labels remain contextual, not attribution.
"""
import re
from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select, func
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import AttackObject, AttackRelationship, Event, IOC, IntelligenceCorrelation
from .intelligence import event_cves, risk_priority, safe_json
from .enrichment_quality import assess_enrichment_quality

router = APIRouter(prefix="/api/advanced-intel", tags=["advanced-threat-intelligence"])
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
EXPLOITDB_SOURCE = "exploit-db"


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def exploit_evidence(events):
    """Classify only source-backed exploit evidence; absence is never a negative finding."""
    sources = {str(event.source_name or "").casefold() for event in events}
    kev_events = [event for event in events if "cisa kev" in str(event.source_name or "").casefold()]
    exploit_events = [event for event in events if EXPLOITDB_SOURCE in str(event.source_name or "").casefold()]
    if kev_events:
        status = "known_exploited"
        label = "Known exploited (CISA KEV)"
    elif exploit_events:
        status = "public_exploit_reference"
        label = "Public exploit reference (Exploit-DB)"
    else:
        status = "no_exploit_evidence"
        label = "No exploit evidence in collected sources"
    return {
        "status": status,
        "label": label,
        "known_exploited": bool(kev_events),
        "public_exploit_reference": bool(exploit_events),
        "kev_records": len(kev_events),
        "exploit_references": len(exploit_events),
        "sources": sorted({event.source_name for event in events if event.source_name}),
        "interpretation": (
            "CISA KEV records indicate known exploitation in the wild."
            if kev_events else
            "Exploit-DB records indicate a public exploit reference, not exploitation in the wild."
            if exploit_events else
            "No matching exploit evidence was found in the currently collected sources; this is not proof that no exploit exists."
        ),
    }


def malware_name_matches(ioc_name, names):
    """Exact normalized family-name or alias match; deliberately avoids fuzzy attribution."""
    value = (ioc_name or "").strip().casefold()
    return bool(value) and value in {
        str(name).strip().casefold() for name in names if isinstance(name, str) and name.strip()
    }


def explicit_technique_ids(text):
    """Return only explicit ATT&CK technique identifiers present in source text."""
    return sorted({value.upper() for value in re.findall(
        r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])", text or "", re.I
    )})


def campaign_assessment_status(correlations, relationships):
    """Separate observed telemetry links from published framework context."""
    if any(link.event_id or link.ioc_id for link in correlations):
        return "telemetry_linked"
    if relationships:
        return "framework_context_only"
    return "unassessed"


def _event_payload(event):
    return {
        "id": event.id,
        "title": event.title,
        "summary": (event.summary or "")[:1200],
        "source": event.source_name,
        "url": event.url,
        "published_at": event.published_at,
        "cvss": event.cvss_score,
        "cvss_severity": event.cvss_severity,
        "epss": event.epss_score,
        "epss_percentile": event.epss_percentile,
        "kev": "cisa kev" in str(event.source_name or "").casefold(),
        "exploit_db": EXPLOITDB_SOURCE in str(event.source_name or "").casefold(),
    }


@router.get("/exploits")
def exploit_intelligence(
    q: str | None = Query(None, max_length=160),
    status: str | None = Query(None, pattern="^(known_exploited|public_exploit_reference|no_exploit_evidence)$"),
    limit: int = Query(100, ge=1, le=300),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """CVE-centric exploit view with explicit source provenance and existing risk context."""
    events = db.scalars(
        select(Event).where(Event.category == "vulnerability")
        .order_by(Event.published_at.desc().nullslast(), Event.id.desc())
        .limit(5000)
    ).all()
    grouped = {}
    for event in events:
        cves = event_cves(event)
        if not cves and event.external_id and CVE_RE.fullmatch(event.external_id):
            cves = [event.external_id.upper()]
        for cve in cves:
            grouped.setdefault(cve, []).append(event)

    items = []
    for cve, records in grouped.items():
        evidence = exploit_evidence(records)
        if status and evidence["status"] != status:
            continue
        searchable = " ".join(
            [cve] + [str(value or "") for event in records for value in
                     (event.title, event.summary, event.source_name, event.external_id)]
        )
        if q and q.casefold() not in searchable.casefold():
            continue
        scored = [risk_priority(event) for event in records]
        available_scores = [item["score"] for item in scored if item.get("score") is not None]
        best_cvss = max((float(event.cvss_score) for event in records if event.cvss_score is not None), default=None)
        best_epss = max((float(event.epss_score) for event in records if event.epss_score is not None), default=None)
        best_percentile = max((float(event.epss_percentile) for event in records if event.epss_percentile is not None), default=None)
        items.append({
            "cve": cve,
            "title": next((event.title for event in records if event.title), cve),
            "event_count": len(records),
            "first_observed": min((event.published_at or event.collected_at for event in records), default=None),
            "last_observed": max((event.published_at or event.collected_at for event in records), default=None),
            "cvss": best_cvss,
            "epss": best_epss,
            "epss_percentile": best_percentile,
            "priority_score": max(available_scores) if available_scores else None,
            "exploitation": evidence,
            "events": [_event_payload(event) for event in records[:12]],
            "references": [{"source": event.source_name, "url": event.url, "title": event.title}
                           for event in records if event.url][:20],
            "caveat": "Public exploit availability, known exploitation and vulnerability severity are separate signals.",
        })
    items.sort(key=lambda item: (
        item["exploitation"]["known_exploited"],
        item["exploitation"]["public_exploit_reference"],
        item["epss"] if item["epss"] is not None else -1,
        item["cvss"] if item["cvss"] is not None else -1,
    ), reverse=True)
    counts = Counter(item["exploitation"]["status"] for item in items)
    return {
        "generated_at": datetime.now(timezone.utc),
        "total": len(items),
        "items": items[offset:offset + limit],
        "summary": {
            "known_exploited": counts.get("known_exploited", 0),
            "public_exploit_reference": counts.get("public_exploit_reference", 0),
            "no_exploit_evidence": counts.get("no_exploit_evidence", 0),
        },
        "method": "CVE aggregation from persisted vulnerability events, CISA KEV and Exploit-DB source labels; CVSS/EPSS risk context uses the existing transparent prioritization function.",
        "limitations": [
            "CISA KEV is treated as known exploitation evidence; Exploit-DB is treated only as public exploit reference.",
            "No exploit evidence means no match in currently collected sources, not proof of exploit absence.",
            "CVSS and EPSS are prioritization signals, not proof of exploitability or organizational exposure.",
        ],
    }


@router.get("/malware")
def malware_intelligence_v2(
    q: str | None = Query(None, max_length=160),
    limit: int = Query(100, ge=1, le=300),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Enrich ATT&CK malware/software profiles with exact IOC family-label evidence."""
    objects = db.scalars(
        select(AttackObject).where(
            AttackObject.object_type.in_(["malware", "tool"]),
            AttackObject.revoked.is_(False),
            AttackObject.deprecated.is_(False),
        ).order_by(AttackObject.name).limit(1500)
    ).all()
    output = []
    object_refs = [obj.stix_id for obj in objects]
    related_objects = {
        obj.stix_id: obj for obj in db.scalars(select(AttackObject)).all()
    }
    relationships_by_object = {}
    if object_refs:
        relationships = db.scalars(select(AttackRelationship).where(
            AttackRelationship.revoked.is_(False),
            or_(AttackRelationship.source_ref.in_(object_refs),
                AttackRelationship.target_ref.in_(object_refs)),
        )).all()
        for rel in relationships:
            for ref in (rel.source_ref, rel.target_ref):
                if ref in object_refs:
                    relationships_by_object.setdefault(ref, []).append(rel)
    iocs = db.scalars(
        select(IOC).where(IOC.malware.is_not(None), IOC.malware != "")
        .order_by(IOC.reputation_score.desc().nullslast(), IOC.last_seen.desc().nullslast())
        .limit(5000)
    ).all()
    iocs_by_malware = {}
    for ioc in iocs:
        label = (ioc.malware or "").strip().casefold()
        if label:
            iocs_by_malware.setdefault(label, []).append(ioc)
    for obj in objects:
        aliases = safe_json(obj.aliases)
        names = [obj.name] + [value for value in aliases if isinstance(value, str)]
        if q and q.casefold() not in " ".join(names + [obj.description or "", obj.external_id or ""]).casefold():
            continue
        matched_by_id = {
            ioc.id: ioc
            for name in names
            for ioc in iocs_by_malware.get(name.strip().casefold(), [])
        }
        matched = list(matched_by_id.values())
        rels = relationships_by_object.get(obj.stix_id, [])
        related = []
        for rel in rels:
            other_ref = rel.target_ref if rel.source_ref == obj.stix_id else rel.source_ref
            other = related_objects.get(other_ref)
            if other and other.object_type in {"intrusion-set", "campaign"}:
                related.append({
                    "name": other.name,
                    "type": other.object_type,
                    "external_id": other.external_id,
                    "url": other.url,
                    "relationship": rel.relationship_type,
                    "source": "MITRE ATT&CK STIX relationship",
                })
        if q and not matched and q.casefold() not in obj.name.casefold() and not any(
            q.casefold() in str(ioc.ioc_value).casefold() for ioc in matched
        ):
            continue
        scores = [float(ioc.reputation_score) for ioc in matched if ioc.reputation_score is not None]
        sources = Counter(ioc.source_name for ioc in matched if ioc.source_name)
        output.append({
            "stix_id": obj.stix_id,
            "external_id": obj.external_id,
            "name": obj.name,
            "type": obj.object_type,
            "aliases": aliases,
            "description": (obj.description or "")[:3000],
            "url": obj.url,
            "modified_at": obj.modified_at,
            "telemetry": {
                "matched_ioc_count": len(matched),
                "scored_ioc_count": len(scores),
                "average_reputation": round(sum(scores) / len(scores), 1) if scores else None,
                "highest_reputation": max(scores) if scores else None,
                "sources": dict(sources),
                "latest_observation": max((ioc.last_seen or ioc.first_seen for ioc in matched
                    if ioc.last_seen or ioc.first_seen), default=None),
                "iocs": [{
                    "id": ioc.id, "value": ioc.ioc_value, "type": ioc.ioc_type,
                    "source": ioc.source_name, "reputation": ioc.reputation_score,
                    "confidence": ioc.confidence, "first_seen": ioc.first_seen,
                    "last_seen": ioc.last_seen, "reference": ioc.reference,
                } for ioc in matched[:25]],
                "matching_semantics": "Exact case-insensitive malware family label or ATT&CK alias match.",
            },
            "documented_relationships": related[:40],
            "assessment": "IOC labels are contextual family matches, not proof of sample execution, infection or actor ownership.",
        })
    output.sort(key=lambda item: (
        item["telemetry"]["matched_ioc_count"],
        item["telemetry"]["highest_reputation"] if item["telemetry"]["highest_reputation"] is not None else -1,
    ), reverse=True)
    return {
        "generated_at": datetime.now(timezone.utc),
        "total": len(output),
        "items": output[offset:offset + limit],
        "method": "MITRE ATT&CK malware/tool objects enriched with exact malware-family IOC labels, source diversity and observation recency.",
        "limitations": [
            "Exact malware labels can be generic or reused; they are contextual leads only.",
            "ATT&CK relationships are published framework knowledge, not incident attribution.",
            "No matched IOC means no currently stored exact family-label match, not absence of malware activity.",
        ],
    }


@router.get("/coverage")
def advanced_intel_coverage(db: Session = Depends(get_db)):
    """Compact source and dataset coverage for Phase 6 dashboards."""
    events = db.scalars(select(Event).where(Event.category == "vulnerability")).all()
    cves = {}
    for event in events:
        identifiers = event_cves(event)
        if not identifiers and event.external_id and CVE_RE.fullmatch(event.external_id):
            identifiers = [event.external_id.upper()]
        for cve in identifiers:
            cves.setdefault(cve, []).append(event)
    malware = db.scalar(select(func.count(AttackObject.id)).where(
        AttackObject.object_type.in_(["malware", "tool"]),
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
    )) or 0
    return {
        "generated_at": datetime.now(timezone.utc),
        "vulnerability_events": len(events),
        "unique_cves": len(cves),
        "cves_with_kev": sum(1 for rows in cves.values() if exploit_evidence(rows)["known_exploited"]),
        "cves_with_public_exploit_reference": sum(1 for rows in cves.values()
            if exploit_evidence(rows)["public_exploit_reference"]),
        "attack_malware_and_tools": malware,
        "malware_labelled_iocs": db.scalar(select(func.count(IOC.id)).where(
            IOC.malware.is_not(None), IOC.malware != "")) or 0,
        "note": "Coverage counts describe ingested records, not global threat prevalence.",
    }



@router.get("/attack-coverage")
def attack_technique_coverage(
    q: str | None = Query(None, max_length=160),
    limit: int = Query(100, ge=1, le=300),
    db: Session = Depends(get_db),
):
    """Measure explicit and stored technique mappings without inventing detection coverage."""
    events = db.scalars(select(Event).order_by(
        Event.published_at.desc().nullslast(), Event.id.desc()
    ).limit(3000)).all()
    techniques = db.scalars(select(AttackObject).where(
        AttackObject.object_type == "attack-pattern",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
    )).all()
    by_external_id = {
        obj.external_id.upper(): obj for obj in techniques if obj.external_id
    }
    mapped = {}
    for event in events:
        event_text = " ".join((event.title or "", event.summary or "", event.external_id or ""))
        if q and q.casefold() not in event_text.casefold():
            continue
        for technique_id in explicit_technique_ids(event_text):
            obj = by_external_id.get(technique_id)
            if obj:
                mapped.setdefault(obj.id, {}).setdefault(event.id, []).append({
                    "kind": "explicit_technique_id",
                    "confidence": "explicit_reference",
                    "evidence": "ATT&CK technique identifier appears explicitly in the event title, summary or external identifier.",
                    "source": event.source_name,
                })
    event_ids = [event.id for event in events]
    if event_ids and by_external_id:
        correlations = db.scalars(select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.event_id.in_(event_ids),
            IntelligenceCorrelation.attack_object_id.in_([obj.id for obj in techniques]),
        ).order_by(IntelligenceCorrelation.confidence.desc()).limit(20000)).all()
        event_by_id = {event.id: event for event in events}
        for link in correlations:
            event = event_by_id.get(link.event_id)
            if not event or (q and q.casefold() not in " ".join(
                (event.title or "", event.summary or "", event.external_id or "")
            ).casefold()):
                continue
            mapped.setdefault(link.attack_object_id, {}).setdefault(event.id, []).append({
                "kind": "stored_correlation",
                "confidence": link.confidence,
                "evidence": (link.evidence or "Stored CyberPulse intelligence correlation")[:1200],
                "source": event.source_name,
            })
    event_by_id = {event.id: event for event in events}
    items = []
    tactic_counts = Counter()
    mapped_event_ids = set()
    for obj_id, event_links in mapped.items():
        obj = next((candidate for candidate in techniques if candidate.id == obj_id), None)
        if not obj:
            continue
        related_events = []
        evidence_kinds = Counter()
        for event_id, evidence_items in event_links.items():
            event = event_by_id.get(event_id)
            if not event:
                continue
            mapped_event_ids.add(event_id)
            for evidence_item in evidence_items:
                evidence_kinds[evidence_item["kind"]] += 1
            related_events.append({
                "id": event.id, "title": event.title, "source": event.source_name,
                "url": event.url, "published_at": event.published_at,
                "evidence": evidence_items,
            })
        tactics = safe_json(obj.kill_chain_phases)
        for tactic in tactics:
            tactic_counts[tactic] += len(related_events)
        related_events.sort(key=lambda item: item["published_at"].isoformat() if item["published_at"] else "", reverse=True)
        items.append({
            "id": obj.external_id, "name": obj.name, "url": obj.url,
            "description": (obj.description or "")[:1200],
            "tactics": tactics, "platforms": safe_json(obj.platforms),
            "event_count": len(related_events), "evidence_kinds": dict(evidence_kinds),
            "events": related_events[:8],
            "semantics": "A mapping indicates an explicit technique identifier or a stored correlation, not proof that the technique was executed or detected.",
        })
    items.sort(key=lambda item: (item["event_count"], item["id"] or ""), reverse=True)
    total_events = len([event for event in events if not q or q.casefold() in " ".join(
        (event.title or "", event.summary or "", event.external_id or "")
    ).casefold()])
    return {
        "generated_at": datetime.now(timezone.utc),
        "total_events": total_events,
        "mapped_events": len(mapped_event_ids),
        "unmapped_events": max(0, total_events - len(mapped_event_ids)),
        "mapping_coverage_percent": round(len(mapped_event_ids) / total_events * 100, 1) if total_events else None,
        "technique_count": len(items),
        "items": items[:limit],
        "tactics": [{"name": name, "event_mappings": count} for name, count in
                    sorted(tactic_counts.items(), key=lambda pair: pair[1], reverse=True)],
        "method": "Explicit ATT&CK technique IDs in event text plus persisted event-to-attack-pattern correlations.",
        "limitations": [
            "This is mapping coverage in collected public intelligence, not defensive detection coverage.",
            "Unmapped events do not imply absence of ATT&CK techniques.",
            "Technique mappings and tactic labels do not establish chronology, execution or attribution.",
        ],
    }



@router.get("/campaigns")
def campaign_intelligence_v2(
    q: str | None = Query(None, max_length=160),
    limit: int = Query(100, ge=1, le=300),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Campaign context with explicit telemetry provenance and no inferred actor attribution."""
    campaigns = db.scalars(select(AttackObject).where(
        AttackObject.object_type == "campaign",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False),
    ).order_by(AttackObject.name).limit(1000)).all()
    campaign_ids = [item.id for item in campaigns]
    campaign_refs = {item.stix_id for item in campaigns}
    relationships = []
    correlations = []
    if campaign_refs:
        relationships = db.scalars(select(AttackRelationship).where(
            AttackRelationship.revoked.is_(False),
            or_(AttackRelationship.source_ref.in_(campaign_refs),
                AttackRelationship.target_ref.in_(campaign_refs)),
        ).limit(12000)).all()
    if campaign_ids:
        correlations = db.scalars(select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.attack_object_id.in_(campaign_ids)
        ).order_by(IntelligenceCorrelation.confidence.desc()).limit(20000)).all()
    objects_by_ref = {
        obj.stix_id: obj for obj in db.scalars(select(AttackObject)).all()
    }
    rels_by_campaign = {}
    for rel in relationships:
        for ref in (rel.source_ref, rel.target_ref):
            if ref in campaign_refs:
                rels_by_campaign.setdefault(ref, []).append(rel)
    correlations_by_campaign = {}
    for link in correlations:
        correlations_by_campaign.setdefault(link.attack_object_id, []).append(link)
    event_ids = {link.event_id for link in correlations if link.event_id}
    ioc_ids = {link.ioc_id for link in correlations if link.ioc_id}
    events_by_id = {
        item.id: item for item in db.scalars(select(Event).where(Event.id.in_(event_ids))).all()
    } if event_ids else {}
    iocs_by_id = {
        item.id: item for item in db.scalars(select(IOC).where(IOC.id.in_(ioc_ids))).all()
    } if ioc_ids else {}
    output = []
    for campaign in campaigns:
        rels = rels_by_campaign.get(campaign.stix_id, [])
        links = correlations_by_campaign.get(campaign.id, [])
        related = []
        for rel in rels:
            other_ref = rel.target_ref if rel.source_ref == campaign.stix_id else rel.source_ref
            other = objects_by_ref.get(other_ref)
            if other:
                related.append({
                    "name": other.name, "type": other.object_type,
                    "external_id": other.external_id, "url": other.url,
                    "relationship": rel.relationship_type,
                    "source": "MITRE ATT&CK STIX framework relationship",
                })
        event_rows = []
        ioc_rows = []
        evidence_rows = []
        for link in links:
            event = events_by_id.get(link.event_id) if link.event_id else None
            ioc = iocs_by_id.get(link.ioc_id) if link.ioc_id else None
            if event:
                event_rows.append({
                    "id": event.id, "title": event.title, "source": event.source_name,
                    "url": event.url, "published_at": event.published_at,
                })
            if ioc:
                ioc_rows.append({
                    "id": ioc.id, "value": ioc.ioc_value, "type": ioc.ioc_type,
                    "source": ioc.source_name, "malware": ioc.malware,
                    "reputation": ioc.reputation_score, "reference": ioc.reference,
                })
            evidence_rows.append({
                "correlation_id": link.id,
                "correlation_type": link.correlation_type,
                "recorded_confidence": link.confidence,
                "evidence": (link.evidence or "")[:1600],
                "event_id": link.event_id, "ioc_id": link.ioc_id,
                "event_title": event.title if event else None,
                "ioc_value": ioc.ioc_value if ioc else None,
                "semantics": "Stored CyberPulse correlation; confidence is a heuristic evidence-strength value, not probability.",
            })
        searchable = " ".join(
            [campaign.name, campaign.description or "", campaign.external_id or ""]
            + [row["name"] for row in related]
            + [row["title"] for row in event_rows]
            + [row["value"] for row in ioc_rows]
        )
        if q and q.casefold() not in searchable.casefold():
            continue
        status = campaign_assessment_status(links, rels)
        recorded_scores = [int(link.confidence) for link in links if link.confidence is not None]
        output.append({
            "stix_id": campaign.stix_id, "external_id": campaign.external_id,
            "name": campaign.name, "description": (campaign.description or "")[:3000],
            "url": campaign.url, "modified_at": campaign.modified_at,
            "assessment_status": status,
            "recorded_confidence_max": max(recorded_scores) if recorded_scores else None,
            "telemetry_link_count": len(links),
            "event_count": len({row["id"] for row in event_rows}),
            "ioc_count": len({row["id"] for row in ioc_rows}),
            "events": list({row["id"]: row for row in event_rows}.values())[:30],
            "iocs": list({row["id"]: row for row in ioc_rows}.values())[:30],
            "evidence": evidence_rows[:50],
            "documented_relationships": related[:50],
            "assessment": (
                "Stored event/IOC correlations provide telemetry context for analyst review; no actor attribution is asserted."
                if status == "telemetry_linked" else
                "Only published ATT&CK framework relationships are available; no campaign-specific telemetry link is currently stored."
                if status == "framework_context_only" else
                "No campaign-specific telemetry or framework relationship is currently available in the collected dataset."
            ),
            "limitations": [
                "Campaign-to-actor relationships from ATT&CK describe published framework knowledge, not attribution of observed events.",
                "Stored correlation confidence is heuristic, not a statistical probability.",
                "Missing links reflect current data coverage, not proof of no campaign activity.",
            ],
        })
    output.sort(key=lambda item: (
        item["assessment_status"] == "telemetry_linked",
        item["telemetry_link_count"],
        item["recorded_confidence_max"] if item["recorded_confidence_max"] is not None else -1,
        item["name"].casefold(),
    ), reverse=True)
    return {
        "generated_at": datetime.now(timezone.utc),
        "total": len(output),
        "items": output[offset:offset + limit],
        "method": "MITRE ATT&CK campaign objects enriched only with persisted CyberPulse campaign-to-event/IOC correlations and separately reported framework relationships.",
    }


def _cve_enrichment_profile(cve, records):
    latest = max(records, key=lambda event: event.collected_at)
    nvd_records = [event for event in records if event.nvd_last_modified or event.nvd_cvss_vector or event.nvd_description]
    nvd_record = max(nvd_records, key=lambda event: event.nvd_last_modified or event.collected_at) if nvd_records else latest
    checked_records = [event.enrichment_checked_at for event in records if event.enrichment_checked_at]
    checked_at = max(checked_records) if checked_records else None
    epss_score = max((float(event.epss_score) for event in records if event.epss_score is not None), default=None)
    epss_percentile = max((float(event.epss_percentile) for event in records if event.epss_percentile is not None), default=None)
    sources = sorted({source.strip() for event in records for source in (event.source_name or "").split(" | ") if source.strip()})
    cwe_ids = safe_json(nvd_record.nvd_cwe_ids, [])
    quality = assess_enrichment_quality({
        "cvss_vector": nvd_record.nvd_cvss_vector, "cwe_ids": cwe_ids,
        "nvd_description": nvd_record.nvd_description, "nvd_last_modified": nvd_record.nvd_last_modified,
        "epss_score": epss_score, "epss_percentile": epss_percentile,
        "checked_at": checked_at,
    })
    kev_records = [event for event in records if "cisa kev" in (event.source_name or "").casefold()]
    references = [
        {"source": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + cve},
        {"source": "FIRST EPSS", "url": "https://www.first.org/epss"},
    ]
    if kev_records:
        references.append({"source": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
    return {
        "cve": cve, "title": next((event.title for event in records if event.title), cve),
        "event_count": len(records), "sources": sources,
        "cvss": max((float(event.cvss_score) for event in records if event.cvss_score is not None), default=None),
        "cvss_severity": nvd_record.cvss_severity, "cvss_vector": nvd_record.nvd_cvss_vector,
        "cvss_version": nvd_record.nvd_cvss_version,
        "cwe_ids": cwe_ids if isinstance(cwe_ids, list) else [],
        "nvd_description": nvd_record.nvd_description, "nvd_status": nvd_record.nvd_status,
        "nvd_published_at": nvd_record.nvd_published_at, "nvd_last_modified": nvd_record.nvd_last_modified,
        "epss": epss_score, "epss_percentile": epss_percentile,
        "kev": {
            "known_exploited": bool(kev_records),
            "date_added": min((event.kev_date_added for event in kev_records if event.kev_date_added), default=None),
            "due_date": min((event.kev_due_date for event in kev_records if event.kev_due_date), default=None),
            "required_action": next((event.kev_required_action for event in kev_records if event.kev_required_action), None),
            "ransomware_use": next((event.kev_ransomware_use for event in kev_records if event.kev_ransomware_use), None),
            "record_count": len(kev_records),
        },
        "enrichment": quality, "references": references,
        "events": [{"id": event.id, "source": event.source_name, "title": event.title,
                    "url": event.url, "published_at": event.published_at} for event in records[:20]],
        "interpretation": "NVD metadata, FIRST EPSS and CISA KEV are separate source observations. A missing field is unknown, not a negative finding.",
    }


@router.get("/enrichment/coverage")
def enrichment_coverage(db: Session = Depends(get_db)):
    """Report CVE enrichment completeness and freshness from persisted source fields."""
    events = db.scalars(select(Event).where(Event.category == "vulnerability")
        .order_by(Event.id.desc()).limit(10000)).all()
    grouped = {}
    for event in events:
        identifiers = event_cves(event)
        if not identifiers and event.external_id and CVE_RE.fullmatch(event.external_id):
            identifiers = [event.external_id.upper()]
        for cve in identifiers:
            grouped.setdefault(cve, []).append(event)
    counts = Counter()
    for cve, records in grouped.items():
        profile = _cve_enrichment_profile(cve, records)
        counts[profile["enrichment"]["status"]] += 1
        if profile["nvd_last_modified"]: counts["with_nvd_metadata"] += 1
        if profile["epss"] is not None: counts["with_epss"] += 1
        if profile["kev"]["known_exploited"]: counts["known_exploited"] += 1
    total = len(grouped)
    return {
        "generated_at": datetime.now(timezone.utc), "unique_cves": total,
        "status_counts": {key: counts.get(key, 0) for key in ("complete", "partial", "pending", "stale")},
        "with_nvd_metadata": counts["with_nvd_metadata"], "with_epss": counts["with_epss"],
        "known_exploited": counts["known_exploited"],
        "enrichment_coverage_percent": round((counts["complete"] + counts["partial"]) / total * 100, 1) if total else None,
        "note": "Coverage is measured against CVEs in the bounded local event corpus, not the global CVE population. Missing KEV membership is not a negative exploitation finding.",
    }


@router.get("/enrichment/vulnerabilities")
def enriched_vulnerability_profiles(
    q: str | None = Query(None, max_length=160),
    status: str | None = Query(None, pattern="^(complete|partial|pending|stale)$"),
    limit: int = Query(100, ge=1, le=300),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """CVE profiles with NVD, EPSS and CISA KEV metadata and explicit source provenance."""
    events = db.scalars(select(Event).where(Event.category == "vulnerability")
        .order_by(Event.published_at.desc().nullslast(), Event.id.desc()).limit(10000)).all()
    grouped = {}
    for event in events:
        identifiers = event_cves(event)
        if not identifiers and event.external_id and CVE_RE.fullmatch(event.external_id):
            identifiers = [event.external_id.upper()]
        for cve in identifiers:
            grouped.setdefault(cve, []).append(event)
    items = []
    for cve, records in grouped.items():
        profile = _cve_enrichment_profile(cve, records)
        searchable = " ".join([cve, profile["title"], profile["nvd_description"] or "",
                               " ".join(profile["sources"]), " ".join(profile["cwe_ids"])])
        if q and q.casefold() not in searchable.casefold(): continue
        if status and profile["enrichment"]["status"] != status: continue
        items.append(profile)
    items.sort(key=lambda item: (
        item["kev"]["known_exploited"],
        item["epss"] if item["epss"] is not None else -1,
        item["cvss"] if item["cvss"] is not None else -1,
        item["cve"],
    ), reverse=True)
    return {
        "generated_at": datetime.now(timezone.utc), "total": len(items),
        "items": items[offset:offset + limit],
        "method": "Profiles aggregate persisted source records by explicit CVE identifier. NVD, FIRST EPSS and CISA KEV fields retain distinct semantics.",
        "limitations": [
            "NVD CVSS is a severity assessment; FIRST EPSS estimates exploitation probability over the next 30 days.",
            "CISA KEV membership indicates known exploitation; absence from KEV is not proof of non-exploitation.",
            "Enrichment status measures field availability and check freshness, not vulnerability safety or source correctness.",
        ],
    }
