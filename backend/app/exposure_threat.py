"""Evidence-backed correlation between monitored external assets and threat intelligence.

Only exact CVE/IOC overlaps and already persisted IOC intelligence relationships are used.
This module is read-only and never probes or connects to monitored assets.
"""
import json
import re
from collections import Counter, defaultdict

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import (
    AttackObject,
    Event,
    ExternalSurfaceAsset,
    ExternalSurfaceAssessment,
    IOC,
    IntelligenceCorrelation,
)

router = APIRouter(prefix="/api/exposure-threat", tags=["Exposure-to-threat correlation"])
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
THREAT_OBJECT_TYPES = {"intrusion-set", "threat-actor", "campaign", "malware", "tool"}
PRIORITY_ORDER = {"critical": 4, "high": 3, "moderate": 2, "contextual": 1, "none": 0}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _json_object(value):
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(value or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def _normalise_indicator(value):
    if not isinstance(value, str):
        return ""
    return value.strip().casefold().rstrip(".")


def _asset_candidates(asset):
    metadata = _json_object(asset.get("metadata_json"))
    values = {
        asset.get("asset_value"),
        asset.get("root_domain"),
        metadata.get("observed_hostname"),
    }
    hostnames = metadata.get("hostnames")
    if isinstance(hostnames, list):
        values.update(hostnames[:50])
    asset_value = asset.get("asset_value") or ""
    if asset.get("asset_type") == "service" and ":" in asset_value:
        host, port = asset_value.rsplit(":", 1)
        if port.isdigit():
            values.add(host)
    return {normal for value in values if (normal := _normalise_indicator(value))}


def correlate_asset(asset, vulnerabilities, iocs_by_value, intelligence_by_ioc):
    """Build a bounded set of explainable links for one asset from exact evidence."""
    metadata = _json_object(asset.get("metadata_json"))
    asset_confidence = max(0, min(100, int(asset.get("confidence") or 0)))
    links = []
    seen = set()

    def add(link):
        signature = (link["match_type"], str(link.get("entity_id")), link.get("source_record_id"))
        if signature not in seen:
            seen.add(signature)
            links.append(link)

    raw_cves = metadata.get("vulnerabilities")
    cves = sorted({
        str(value).strip().upper()
        for value in (raw_cves if isinstance(raw_cves, list) else [])
        if CVE_RE.fullmatch(str(value).strip())
    })[:100]
    for cve in cves:
        vulnerability = vulnerabilities.get(cve)
        if not vulnerability:
            continue
        cvss = vulnerability.get("cvss_score")
        epss = vulnerability.get("epss_score")
        kev = bool(vulnerability.get("kev_date_added"))
        add({
            "match_type": "exact_cve",
            "entity_type": "vulnerability",
            "entity_id": cve,
            "title": vulnerability.get("title") or cve,
            "source_name": vulnerability.get("source_name"),
            "source_url": vulnerability.get("url"),
            "source_record_id": vulnerability.get("id"),
            "confidence": asset_confidence,
            "evidence": "Exact CVE identifier explicitly present in passive asset metadata.",
            "details": {
                "cvss_score": cvss,
                "epss_score": epss,
                "kev_date_added": vulnerability.get("kev_date_added"),
                "category": vulnerability.get("category"),
            },
            "interpretation": (
                "Identifier-level vulnerability context only; this does not prove that the "
                "observed product or version is affected."
            ),
        })

    for indicator in sorted(_asset_candidates(asset)):
        ioc = iocs_by_value.get(indicator)
        if not ioc:
            continue
        raw_confidence = ioc.get("confidence_score")
        if raw_confidence is None:
            raw_confidence = ioc.get("confidence")
        confidence = asset_confidence if raw_confidence is None else min(
            asset_confidence, max(0, min(100, int(float(raw_confidence))))
        )
        add({
            "match_type": "exact_ioc",
            "entity_type": "ioc",
            "entity_id": ioc.get("ioc_value"),
            "title": ioc.get("ioc_value"),
            "source_name": ioc.get("source_name"),
            "source_url": ioc.get("reference"),
            "source_record_id": ioc.get("id"),
            "confidence": confidence,
            "evidence": "Case-normalized exact indicator value overlap with the monitored asset.",
            "details": {
                "ioc_type": ioc.get("ioc_type"),
                "reputation_score": ioc.get("reputation_score"),
                "threat_type": ioc.get("threat_type"),
                "malware": ioc.get("malware"),
                "last_seen": ioc.get("last_seen"),
            },
            "interpretation": (
                "An exact indicator overlap is an investigation lead; it does not prove asset "
                "ownership, compromise or malicious activity on the asset."
            ),
        })
        for relation in intelligence_by_ioc.get(ioc.get("id"), []):
            attack = relation.get("attack")
            event = relation.get("event")
            if attack and not attack.get("revoked") and not attack.get("deprecated"):
                object_type = attack.get("object_type") or "attack-object"
                if object_type not in THREAT_OBJECT_TYPES:
                    continue
                add({
                    "match_type": "actor_campaign" if object_type in {"intrusion-set", "threat-actor", "campaign"} else "ioc_threat_context",
                    "entity_type": object_type,
                    "entity_id": attack.get("stix_id"),
                    "title": attack.get("name") or attack.get("stix_id"),
                    "source_name": "CyberPulse stored intelligence correlation",
                    "source_url": attack.get("url"),
                    "source_record_id": relation.get("id"),
                    "confidence": min(asset_confidence, max(0, min(100, int(relation.get("confidence") or 0)))),
                    "evidence": relation.get("evidence") or "Explicit stored IOC-to-ATT&CK relationship.",
                    "correlation_type": relation.get("correlation_type"),
                    "details": {"stix_id": attack.get("stix_id"), "object_type": object_type},
                    "interpretation": (
                        "Context is inherited from a stored IOC relationship. It is not proof that "
                        "the actor owns, controls or used the asset."
                    ),
                })
            if event:
                add({
                    "match_type": "threat_event",
                    "entity_type": "event",
                    "entity_id": event.get("id"),
                    "title": event.get("title"),
                    "source_name": event.get("source_name"),
                    "source_url": event.get("url"),
                    "source_record_id": relation.get("id"),
                    "confidence": min(asset_confidence, max(0, min(100, int(relation.get("confidence") or 0)))),
                    "evidence": relation.get("evidence") or "Explicit stored IOC-to-event relationship.",
                    "correlation_type": relation.get("correlation_type"),
                    "details": {
                        "published_at": event.get("published_at"),
                        "category": event.get("category"),
                        "external_id": event.get("external_id"),
                    },
                    "interpretation": "Stored IOC-to-event context for analyst review, not proof of compromise.",
                })

    kev_links = [link for link in links if link["match_type"] == "exact_cve"
                 and link["details"].get("kev_date_added")]
    cvss_values = [float(link["details"]["cvss_score"]) for link in links
                   if link["match_type"] == "exact_cve" and link["details"].get("cvss_score") is not None]
    epss_values = [float(link["details"]["epss_score"]) for link in links
                   if link["match_type"] == "exact_cve" and link["details"].get("epss_score") is not None]
    reputation_values = [float(link["details"]["reputation_score"]) for link in links
                         if link["match_type"] == "exact_ioc" and link["details"].get("reputation_score") is not None]
    direct_links = [link for link in links if link["match_type"] in {"exact_cve", "exact_ioc"}]
    if kev_links or any(value >= 9.0 for value in cvss_values) or any(value >= 95 for value in reputation_values):
        priority = "critical"
    elif any(value >= 7.0 for value in cvss_values) or any(value >= 0.5 for value in epss_values) or any(value >= 75 for value in reputation_values):
        priority = "high"
    elif direct_links:
        priority = "moderate"
    elif links:
        priority = "contextual"
    else:
        priority = "none"

    return {
        "asset": {
            "id": asset.get("id"),
            "organization": asset.get("organization"),
            "asset_type": asset.get("asset_type"),
            "asset_value": asset.get("asset_value"),
            "root_domain": asset.get("root_domain"),
            "source_name": asset.get("source_name"),
            "source_url": asset.get("source_url"),
            "last_seen": asset.get("last_seen"),
            "status": asset.get("status"),
            "confidence": asset_confidence,
            "exposure_score": asset.get("risk_score"),
        },
        "priority": priority,
        "link_count": len(links),
        "matched_cve_count": sum(link["match_type"] == "exact_cve" for link in links),
        "matched_ioc_count": sum(link["match_type"] == "exact_ioc" for link in links),
        "context_link_count": sum(link["match_type"] in {"actor_campaign", "ioc_threat_context", "threat_event"} for link in links),
        "links": links,
        "signals": {
            "kev_match": bool(kev_links),
            "max_cvss": max(cvss_values, default=None),
            "max_epss": max(epss_values, default=None),
            "max_ioc_reputation": max(reputation_values, default=None),
        },
        "interpretation": (
            "Priority is a deterministic triage label based on linked source evidence, not a "
            "probability of compromise or confirmation that a vulnerability affects the asset."
        ),
    }


def _build_report(db, assets):
    if not assets:
        return []
    vulnerability_ids = set()
    indicator_values = set()
    for asset in assets:
        metadata = _json_object(asset.metadata_json)
        vulnerabilities = metadata.get("vulnerabilities")
        if isinstance(vulnerabilities, list):
            vulnerability_ids.update(
                str(value).strip().upper() for value in vulnerabilities
                if CVE_RE.fullmatch(str(value).strip())
            )
        indicator_values.update(_asset_candidates({
            "asset_value": asset.asset_value,
            "root_domain": asset.root_domain,
            "asset_type": asset.asset_type,
            "metadata_json": asset.metadata_json,
        }))

    vulnerabilities = {}
    if vulnerability_ids:
        rows = db.scalars(select(Event).where(
            Event.category == "vulnerability",
            func.upper(Event.external_id).in_(sorted(vulnerability_ids)),
        ).order_by(Event.published_at.desc().nullslast(), Event.id.desc())).all()
        for row in rows:
            key = (row.external_id or "").upper()
            if key and key not in vulnerabilities:
                vulnerabilities[key] = row

    iocs_by_value = {}
    if indicator_values:
        rows = db.scalars(select(IOC).where(
            func.lower(IOC.ioc_value).in_(sorted(indicator_values))
        ).order_by(IOC.updated_at.desc(), IOC.id.desc())).all()
        for row in rows:
            key = _normalise_indicator(row.ioc_value)
            if key and key not in iocs_by_value:
                iocs_by_value[key] = row

    ioc_ids = [row.id for row in iocs_by_value.values()]
    intelligence_by_ioc = defaultdict(list)
    if ioc_ids:
        rows = db.execute(
            select(IntelligenceCorrelation, AttackObject, Event)
            .outerjoin(AttackObject, AttackObject.id == IntelligenceCorrelation.attack_object_id)
            .outerjoin(Event, Event.id == IntelligenceCorrelation.event_id)
            .where(IntelligenceCorrelation.ioc_id.in_(ioc_ids))
            .order_by(IntelligenceCorrelation.confidence.desc(), IntelligenceCorrelation.id.desc())
            .limit(20000)
        ).all()
        for relation, attack, event in rows:
            intelligence_by_ioc[relation.ioc_id].append({
                "id": relation.id,
                "confidence": relation.confidence,
                "correlation_type": relation.correlation_type,
                "evidence": relation.evidence,
                "attack": ({
                    "stix_id": attack.stix_id, "object_type": attack.object_type,
                    "name": attack.name, "url": attack.url, "revoked": attack.revoked,
                    "deprecated": attack.deprecated,
                } if attack else None),
                "event": ({
                    "id": event.id, "title": event.title, "source_name": event.source_name,
                    "url": event.url, "published_at": event.published_at,
                    "category": event.category, "external_id": event.external_id,
                } if event else None),
            })

    vulnerability_map = {
        key: {
            "id": row.id, "title": row.title, "source_name": row.source_name,
            "url": row.url, "cvss_score": row.cvss_score, "epss_score": row.epss_score,
            "kev_date_added": row.kev_date_added, "category": row.category,
        } for key, row in vulnerabilities.items()
    }
    ioc_map = {
        key: {
            "id": row.id, "ioc_value": row.ioc_value, "ioc_type": row.ioc_type,
            "source_name": row.source_name, "reference": row.reference,
            "confidence": row.confidence, "confidence_score": row.confidence_score,
            "reputation_score": row.reputation_score, "threat_type": row.threat_type,
            "malware": row.malware, "last_seen": row.last_seen,
        } for key, row in iocs_by_value.items()
    }

    latest_assessment = {}
    if assets:
        assessment_rows = db.scalars(select(ExternalSurfaceAssessment).where(
            ExternalSurfaceAssessment.asset_id.in_([asset.id for asset in assets])
        ).order_by(ExternalSurfaceAssessment.assessed_at.desc(), ExternalSurfaceAssessment.id.desc())).all()
        for assessment in assessment_rows:
            latest_assessment.setdefault(assessment.asset_id, assessment)

    reports = []
    for asset in assets:
        payload = {
            "id": asset.id, "organization": asset.organization,
            "asset_type": asset.asset_type, "asset_value": asset.asset_value,
            "root_domain": asset.root_domain, "source_name": asset.source_name,
            "source_url": asset.source_url, "last_seen": asset.last_seen,
            "status": asset.status, "confidence": asset.confidence,
            "risk_score": asset.risk_score, "metadata_json": asset.metadata_json,
        }
        report = correlate_asset(payload, vulnerability_map, ioc_map, intelligence_by_ioc)
        assessment = latest_assessment.get(asset.id)
        report["assessment"] = ({
            "risk_score": assessment.risk_score, "risk_band": assessment.risk_band,
            "confidence": assessment.confidence, "coverage_percent": assessment.coverage_percent,
            "assessed_at": assessment.assessed_at,
        } if assessment else None)
        reports.append(report)
    return reports


def _all_reports(db, organization=None):
    query = select(ExternalSurfaceAsset).order_by(
        ExternalSurfaceAsset.last_seen.desc(), ExternalSurfaceAsset.id.desc()
    ).limit(5000)
    if organization:
        query = query.where(ExternalSurfaceAsset.organization == organization)
    assets = db.scalars(query).all()
    reports = _build_report(db, assets)
    return sorted(reports, key=lambda item: (
        PRIORITY_ORDER.get(item["priority"], 0),
        item["asset"]["exposure_score"] if item["asset"]["exposure_score"] is not None else -1,
        str(item["asset"]["last_seen"] or ""),
    ), reverse=True)


@router.get("/summary")
def exposure_threat_summary(
    organization: str | None = Query(None, min_length=1, max_length=160),
    db: Session = Depends(get_db),
):
    reports = _all_reports(db, organization)
    priority_counts = Counter(item["priority"] for item in reports)
    match_counts = Counter(link["match_type"] for item in reports for link in item["links"])
    correlated = sum(item["link_count"] > 0 for item in reports)
    return {
        "total_assets": len(reports),
        "correlated_assets": correlated,
        "unmatched_assets": len(reports) - correlated,
        "priority_counts": dict(priority_counts),
        "match_counts": dict(match_counts),
        "organizations": sorted({item["asset"]["organization"] for item in reports if item["asset"]["organization"]}),
        "scope": "passive_public_sources_and_persisted_cti_relationships",
        "interpretation": "Correlation counts represent source-backed overlaps, not confirmed compromise or vulnerability applicability.",
    }


@router.get("/correlations")
def exposure_threat_correlations(
    organization: str | None = Query(None, min_length=1, max_length=160),
    asset_type: str | None = Query(None, pattern="^(domain|subdomain|certificate|ip|service|nameserver)$"),
    match_type: str | None = Query(None, pattern="^(exact_cve|exact_ioc|actor_campaign|ioc_threat_context|threat_event)$"),
    priority: str | None = Query(None, pattern="^(critical|high|moderate|contextual|none)$"),
    q: str | None = Query(None, min_length=1, max_length=253),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100000),
    db: Session = Depends(get_db),
):
    reports = _all_reports(db, organization)
    query = (q or "").strip().casefold()
    filtered = []
    for item in reports:
        if asset_type and item["asset"]["asset_type"] != asset_type:
            continue
        if priority and item["priority"] != priority:
            continue
        if match_type and not any(link["match_type"] == match_type for link in item["links"]):
            continue
        if query:
            haystack = " ".join([
                str(item["asset"]["asset_value"] or ""),
                str(item["asset"]["organization"] or ""),
                " ".join(str(link.get("title") or "") for link in item["links"]),
                " ".join(str(link.get("entity_id") or "") for link in item["links"]),
            ]).casefold()
            if query not in haystack:
                continue
        filtered.append(item)
    return {
        "items": filtered[offset:offset + limit],
        "count": len(filtered),
        "limit": limit,
        "offset": offset,
        "ordering": "priority_then_exposure_score_then_last_seen",
        "interpretation": "Exact CVE/IOC overlaps and explicit stored IOC relationships only; contextual links are not attribution.",
    }


@router.get("/assets/{asset_id}")
def exposure_threat_asset_detail(asset_id: int, db: Session = Depends(get_db)):
    asset = db.get(ExternalSurfaceAsset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="External surface asset not found")
    reports = _build_report(db, [asset])
    return reports[0] if reports else {"asset": {"id": asset_id}, "links": [], "priority": "none"}
