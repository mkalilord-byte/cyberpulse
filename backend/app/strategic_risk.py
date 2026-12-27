"""Strategic cyber risk intelligence: bounded, evidence-led risk indices and reporting."""
import json
import re
import copy
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, Query, HTTPException\nfrom fastapi.responses import Response
from sqlalchemy import select, func, text
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Event, IOC, IntelligenceCorrelation, AttackObject\nfrom .executive_reports import serialize_report
from .org_intel import _intel_snapshot, COUNTRIES, AMBIGUOUS_ORG_ALIASES, SECURITY_CONTEXT, _organization_evidence

router = APIRouter(prefix="/api/strategic-risk", tags=["Strategic Cyber Risk Intelligence"])
CVE_RE = re.compile(r"\\bCVE-\\d{4}-\\d{4,}\\b", re.I)


def _db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _risk_for_events(events, iocs_by_event=None, campaigns_by_event=None, require_signal=False):
    """Coverage-aware index; entity mention alone is not sufficient to create a zero-risk score."""
    parts, weights = {}, {"vulnerability": 0.45, "ioc_exposure": 0.25, "campaign_exposure": 0.20, "critical_exposure": 0.10}
    vuln_scores = []
    critical = 0
    for event in events:
        # Critical exposure applies to every event category, not only vulnerability records.
        if (event.cvss_severity or event.severity or "").lower() == "critical":
            critical += 1
        if event.category != "vulnerability":
            continue
        factors, factor_weights = [], []
        source_name = (event.source_name or "").casefold()
        if event.cvss_score is not None:
            factors.append(max(0.0, min(10.0, float(event.cvss_score))) * 10); factor_weights.append(0.50)
        if event.epss_score is not None:
            factors.append(max(0.0, min(1.0, float(event.epss_score))) * 100); factor_weights.append(0.25)
        if "cisa kev" in source_name:
            factors.append(100.0); factor_weights.append(0.15)
        if "exploit-db" in source_name:
            factors.append(75.0); factor_weights.append(0.10)
        if factors:
            vuln_scores.append(sum(v*w for v,w in zip(factors,factor_weights))/sum(factor_weights))
    if vuln_scores:
        parts["vulnerability"] = round(sum(vuln_scores)/len(vuln_scores), 1)
    linked_iocs = [ioc for event in events for ioc in ((iocs_by_event or {}).get(event.id, {}).values() if isinstance((iocs_by_event or {}).get(event.id, {}), dict) else (iocs_by_event or {}).get(event.id, []))]
    scored_iocs = [max(0.0,min(100.0,float(x.reputation_score))) for x in linked_iocs if x.reputation_score is not None]
    if scored_iocs:
        parts["ioc_exposure"] = round(sum(scored_iocs)/len(scored_iocs),1)
    campaign_count = sum(len((campaigns_by_event or {}).get(e.id, set())) for e in events)
    if events and campaign_count:
        parts["campaign_exposure"] = round(min(100.0, campaign_count / max(1,len(events)) * 35.0),1)
    if events and (critical > 0 or not require_signal):
        parts["critical_exposure"] = round(100.0*critical/len(events),1)
    signal_event_ids=set()
    for event in events:
        if event.category=="vulnerability" and (event.cvss_score is not None or event.epss_score is not None or "cisa kev" in (event.source_name or "").casefold() or "exploit-db" in (event.source_name or "").casefold()):
            signal_event_ids.add(event.id)
        if (iocs_by_event or {}).get(event.id) or (campaigns_by_event or {}).get(event.id) or (event.cvss_severity or event.severity or "").lower()=="critical":
            signal_event_ids.add(event.id)
    if require_signal and not signal_event_ids:
        parts.clear()
    available = [(parts[k],weights[k]) for k in parts]
    score = round(sum(v*w for v,w in available)/sum(w for _,w in available),1) if available else None
    coverage = round(sum(w for _,w in available)*100)
    level = "unassessed" if score is None else "low" if score < 25 else "moderate" if score < 50 else "high" if score < 75 else "critical"
    return {"score":score,"level":level,"assessment_status":"assessed" if score is not None else "insufficient_evidence",
        "coverage":coverage,"risk_signal_events":len(signal_event_ids),"components":parts,
        "evidence":{"events":len(events),"vulnerability_events":sum(1 for e in events if e.category=="vulnerability"),
        "critical_events":critical,"linked_iocs":len(linked_iocs),"scored_iocs":len(scored_iocs),
        "campaign_links":campaign_count},
        "method":"Weighted mean of available dimensions: vulnerability 45% (CVSS 50%, EPSS 25%, CISA KEV 15%, public Exploit-DB reference 10% capped at 75/100 within component); IOC reputation 25%; campaign-link density 20%; critical-event share 10%. Weights are renormalized over available dimensions. Heuristic index, not probability or confirmed compromise."}


def _event_match(text_value, aliases):
    value = text_value or ""
    return any(re.search(r"(?<![A-Za-z0-9])"+re.escape(alias)+r"(?![A-Za-z0-9])",value,re.I) for alias in aliases)

def _organization_body_match(event, aliases):
    value=((event.title or "")+" "+(event.summary or ""))
    for alias in aliases:
        if alias.lower() in AMBIGUOUS_ORG_ALIASES and not SECURITY_CONTEXT.search(value):
            continue
        if re.search(r"(?<![A-Za-z0-9])"+re.escape(alias)+r"(?![A-Za-z0-9])",value,re.I):
            return True
    return False


def _iso(value):
    return value.isoformat() if value else None


# The overview and executive report use the same expensive bounded analysis.
# Cache per API process so concurrent dashboard requests share one computation.
_STRATEGIC_CACHE_TTL_SECONDS = 90
_STRATEGIC_CACHE_LOCK = threading.RLock()
_STRATEGIC_CACHE = {"expires": 0.0, "payload": None}


def build_strategic_snapshot(db: Session):
    now = time.monotonic()
    with _STRATEGIC_CACHE_LOCK:
        cached = _STRATEGIC_CACHE.get("payload")
        if cached is not None and now < _STRATEGIC_CACHE["expires"]:
            return copy.deepcopy(cached)
        payload = _build_strategic_snapshot_uncached(db)
        _STRATEGIC_CACHE["payload"] = copy.deepcopy(payload)
        _STRATEGIC_CACHE["expires"] = time.monotonic() + _STRATEGIC_CACHE_TTL_SECONDS
        return payload


def _build_strategic_snapshot_uncached(db: Session):
    events, organizations, countries = _intel_snapshot(db)
    events = list(events)
    event_by_id = {e.id:e for e in events}
    iocs = db.scalars(select(IOC).order_by(IOC.updated_at.desc()).limit(5000)).all()
    correlations = db.scalars(select(IntelligenceCorrelation).order_by(IntelligenceCorrelation.created_at.desc()).limit(12000)).all()
    attack_objects = db.scalars(select(AttackObject).where(AttackObject.revoked.is_(False),AttackObject.deprecated.is_(False)).limit(3000)).all()
    ioc_by_id = {x.id:x for x in iocs}
    attack_by_id = {x.id:x for x in attack_objects}
    iocs_by_event, campaigns_by_event = defaultdict(dict), defaultdict(set)
    for row in correlations:
        if row.event_id not in event_by_id:
            continue
        if row.ioc_id in ioc_by_id:
            iocs_by_event[row.event_id][row.ioc_id]=ioc_by_id[row.ioc_id]
        if row.attack_object_id in attack_by_id:
            obj=attack_by_id[row.attack_object_id]
            if obj.object_type in {"campaign","intrusion-set"}:
                campaigns_by_event[row.event_id].add(obj.stix_id)
    org_profiles=[]
    org_event_ids={}
    for org in organizations:
        if org.get("entity_type","organization") != "organization":
            continue
        aliases=org.get("matched_aliases",[])
        matched=[e for e in events if _organization_body_match(e,aliases)]
        if not matched: continue
        org_event_ids[org["slug"]]=[e.id for e in matched]
        potentially_affected=sum(1 for e in matched if any(x.get("role")=="potentially_affected_entity" for x in _organization_evidence(e,aliases) if x.get("field") in {"title","summary"}))
        high_confidence=sum(1 for e in matched if any(x.get("confidence",0)>=80 for x in _organization_evidence(e,aliases) if x.get("field") in {"title","summary"}))
        risk=_risk_for_events(matched,iocs_by_event,campaigns_by_event,require_signal=True)
        org_profiles.append({"name":org["name"],"slug":org["slug"],"entity_type":"organization",
            "classification_status":"curated","sector":org["sector"],
            "hq_country":org.get("hq_country"),"event_count":len(matched),
            "potentially_affected_event_count":potentially_affected,
            "high_confidence_event_count":high_confidence,
            "vulnerability_count":sum(1 for e in matched if e.category=="vulnerability"),
            "last_seen":_iso(max((e.published_at or e.collected_at for e in matched if e.published_at or e.collected_at),default=None)),
            **risk})
    publisher_by_code={x.get("code"):x.get("publisher_country_breakdown",{}) for x in countries}
    country_profiles=[]
    for name,code,aliases in COUNTRIES:
        matched=[e for e in events if _event_match((e.title or "")+" "+(e.summary or ""),aliases)]
        if not matched: continue
        risk=_risk_for_events(matched,iocs_by_event,campaigns_by_event,require_signal=True)
        country_profiles.append({"name":name,"code":code,"mention_count":len(matched),
            "publisher_country_breakdown":publisher_by_code.get(code,{}),**risk})
    sectors=[]
    by_sector=defaultdict(list)
    for org in org_profiles:
        by_sector[org["sector"]].extend([event_by_id[x] for x in org_event_ids.get(org["slug"],[]) if x in event_by_id])
    for sector, rows in by_sector.items():
        unique={e.id:e for e in rows}
        risk=_risk_for_events(list(unique.values()),iocs_by_event,campaigns_by_event,require_signal=True)
        sectors.append({"name":sector,"organization_count":sum(1 for x in org_profiles if x["sector"]==sector),
            "event_count":len(unique),**risk})
    org_profiles.sort(key=lambda x:(x["score"] is not None,x["score"] if x["score"] is not None else -1,x["event_count"]),reverse=True)
    country_profiles.sort(key=lambda x:(x["score"] is not None,x["score"] if x["score"] is not None else -1,x["mention_count"]),reverse=True)
    sectors.sort(key=lambda x:(x["score"] is not None,x["score"] if x["score"] is not None else -1,x["event_count"]),reverse=True)
    now=datetime.now(timezone.utc)
    vulnerability_events=[e for e in events if e.category=="vulnerability"]
    monthly=defaultdict(lambda:{"month":"","events":0,"vulnerabilities":0,"critical":0,"kev":0})
    for e in events:
        stamp=e.published_at or e.collected_at
        if not stamp: continue
        key=stamp.strftime("%Y-%m")
        row=monthly[key];row["month"]=key;row["events"]+=1
        if e.category=="vulnerability":row["vulnerabilities"]+=1
        if (e.cvss_severity or e.severity or "").lower()=="critical":row["critical"]+=1
        if "CISA KEV" in (e.source_name or ""):row["kev"]+=1
    total_events=len(events)
    global_risk=_risk_for_events(events,iocs_by_event,campaigns_by_event)
    return {"generated_at":now.isoformat(),"window_days":90,"coverage":{"events_analyzed":total_events,
        "iocs_analyzed":len(iocs),"correlations_analyzed":len(correlations),"attack_objects_analyzed":len(attack_objects),
        "corpus_limit_events":5000,"corpus_limit_iocs":5000,"corpus_limit_correlations":12000,"corpus_limit_attack_objects":3000},
        "global":{**global_risk,"total_events":total_events,"vulnerability_events":len(vulnerability_events),
            "kev_events":sum(1 for e in vulnerability_events if "CISA KEV" in (e.source_name or "")),
            "critical_events":sum(1 for e in events if (e.cvss_severity or e.severity or "").lower()=="critical")},
        "organizations":org_profiles[:100],"countries":country_profiles[:60],"sectors":sectors,
        "monthly_trend":[monthly[k] for k in sorted(monthly)][-18:],
        "top_vulnerabilities":[{"cve":e.external_id,"title":e.title,"cvss":e.cvss_score,"epss":e.epss_score,
            "kev":"CISA KEV" in (e.source_name or ""),"source":e.source_name,"url":e.url,"published_at":_iso(e.published_at)}
            for e in sorted(vulnerability_events,key=lambda x:("CISA KEV" in (x.source_name or ""), (x.epss_score or 0), (x.cvss_score or 0)),reverse=True)[:20]],
        "methodology":"Organization rankings include only the curated organization catalogue; dynamic CISA KEV vendorProject names remain unclassified vendor/product entities until reviewed and are excluded from company rankings. Organization and country associations are explicit title/summary text mentions, not confirmed victims or attack origin. Entity-specific scores are emitted only when at least one measurable vulnerability, IOC reputation, campaign-link or critical-event signal exists; mention-only entities are unassessed, not zero-risk. Sector values inherit curated organization metadata. Campaign exposure counts stored links to ATT&CK campaign/intrusion-set objects; it is not attribution.",
        "risk_method":global_risk["method"]}


@router.get("/overview")
def strategic_overview(db:Session=Depends(_db)):
    return build_strategic_snapshot(db)


@router.get("/history")
def strategic_history(limit:int=Query(24,ge=1,le=100),db:Session=Depends(_db)):
    result=db.execute(text(
        "SELECT id, generated_at, payload FROM strategic_risk_snapshots ORDER BY generated_at DESC LIMIT :limit"
    ),{"limit":limit}).all()
    history=[]
    for row in reversed(result):
        try:
            payload=json.loads(row.payload) if isinstance(row.payload,str) else row.payload
        except Exception:
            continue
        history.append({"id":row.id,"generated_at":row.generated_at.isoformat() if row.generated_at else None,
            "global_score":payload.get("global",{}).get("score"),"global_level":payload.get("global",{}).get("level"),
            "organizations":len(payload.get("organizations",[])),"countries":len(payload.get("countries",[]))})
    return {"history":history,"note":"Snapshots are recorded after successful collector cycles. The history begins with the first deployment of this feature."}


@router.get("/report")
def strategic_report(db:Session=Depends(_db)):
    snapshot=build_strategic_snapshot(db)
    snapshot["report_type"]="Strategic Cyber Risk Brief"
    snapshot["executive_summary"]=(
        f"CyberPulse analyzed {snapshot['coverage']['events_analyzed']} public event records. "
        f"The current global evidence-weighted risk index is {snapshot['global']['score'] if snapshot['global']['score'] is not None else 'unassessed'} "
        f"({snapshot['global']['level']}); coverage is {snapshot['global']['coverage']}%."
    )
    snapshot["priority_findings"]=[
        {"type":"organization","name":x["name"],"score":x["score"],"level":x["level"],
         "events":x["event_count"],"risk_signal_events":x.get("risk_signal_events",0)}
        for x in [r for r in snapshot["organizations"] if r.get("score") is not None][:5]]
    snapshot["priority_findings"] += [
        {"type":"country_text_mention","name":x["name"],"score":x["score"],"level":x["level"],
         "mentions":x["mention_count"],"risk_signal_events":x.get("risk_signal_events",0)}
        for x in [r for r in snapshot["countries"] if r.get("score") is not None][:5]]
    snapshot["limitations"]=[
        "This is public-source intelligence, not an assessment of an organization's internal security posture.",
        "Country and organization matches are text mentions and must not be interpreted as confirmed victims or attack origin.",
        "Unclassified CISA KEV vendor/product names are excluded from organization rankings until reviewed.",
        "Entities without measurable vulnerability, IOC, campaign or critical-event signals are marked unassessed, not zero-risk.",
        "All risk scores are heuristic, coverage-aware indices, not probabilities or loss forecasts.",
        "Snapshot history starts when scheduled collection is enabled for this feature."
    ]
    return snapshot



@router.get("/report/export")
def strategic_report_export(
    format: str = Query("json", description="Export format: json, csv or html"),
    db: Session = Depends(_db),
):
    """Download a portable executive brief in JSON, CSV or print-ready HTML."""
    if format not in {"json", "csv", "html"}:
        raise HTTPException(status_code=400, detail="Supported formats are json, csv and html")
    payload = strategic_report(db)
    body, media_type, extension = serialize_report(payload, format)
    filename = f"cyberpulse-strategic-risk-brief.{extension}"
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
