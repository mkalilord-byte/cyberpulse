"""Organization and country intelligence built from explicitly cited public-event text.

Country associations are text mentions, not incident origin or victim-location attribution.
Organization associations are name/alias matches, not confirmation of compromise.
"""
import re
import json
import time
import copy
from threading import RLock
from functools import lru_cache
from collections import Counter
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, func, text
from sqlalchemy.orm import Session
from .db import SessionLocal
from .models import Event, IOC, AttackObject, IntelligenceCorrelation

router = APIRouter(prefix="/api/org-intel", tags=["Organization & Country Intelligence"])

# Curated aliases make matching deterministic and explainable. This is not an exhaustive
# company registry; the dataset grows through reviewed additions, not fuzzy attribution.
ORGANIZATIONS = [
    {"name":"Microsoft","slug":"microsoft","aliases":["Microsoft","Microsoft Azure","Microsoft 365"],"sector":"Technology","hq_country":"United States"},
    {"name":"Apple","slug":"apple","aliases":["Apple","Apple Inc."],"sector":"Technology","hq_country":"United States"},
    {"name":"Google","slug":"google","aliases":["Google","Google Cloud","Alphabet"],"sector":"Technology","hq_country":"United States"},
    {"name":"Amazon","slug":"amazon","aliases":["Amazon","AWS","Amazon Web Services"],"sector":"Technology / Cloud","hq_country":"United States"},
    {"name":"Cisco","slug":"cisco","aliases":["Cisco","Cisco Systems"],"sector":"Networking","hq_country":"United States"},
    {"name":"Oracle","slug":"oracle","aliases":["Oracle"],"sector":"Technology","hq_country":"United States"},
    {"name":"IBM","slug":"ibm","aliases":["IBM"],"sector":"Technology","hq_country":"United States"},
    {"name":"Fortinet","slug":"fortinet","aliases":["Fortinet"],"sector":"Cybersecurity","hq_country":"United States"},
    {"name":"Palo Alto Networks","slug":"palo-alto-networks","aliases":["Palo Alto Networks","PAN-OS"],"sector":"Cybersecurity","hq_country":"United States"},
    {"name":"Check Point","slug":"check-point","aliases":["Check Point","Check Point Software"],"sector":"Cybersecurity","hq_country":"Israel"},
    {"name":"Broadcom","slug":"broadcom","aliases":["Broadcom","VMware"],"sector":"Technology","hq_country":"United States"},
    {"name":"Adobe","slug":"adobe","aliases":["Adobe"],"sector":"Technology","hq_country":"United States"},
    {"name":"SAP","slug":"sap","aliases":["SAP"],"sector":"Enterprise software","hq_country":"Germany"},
    {"name":"Siemens","slug":"siemens","aliases":["Siemens"],"sector":"Industrial / OT","hq_country":"Germany"},
    {"name":"Schneider Electric","slug":"schneider-electric","aliases":["Schneider Electric"],"sector":"Industrial / OT","hq_country":"France"},
    {"name":"Mitsubishi Electric","slug":"mitsubishi-electric","aliases":["Mitsubishi Electric"],"sector":"Industrial / OT","hq_country":"Japan"},
    {"name":"Rockwell Automation","slug":"rockwell-automation","aliases":["Rockwell Automation"],"sector":"Industrial / OT","hq_country":"United States"},
    {"name":"Cisco Talos","slug":"cisco-talos","aliases":["Cisco Talos"],"sector":"Cybersecurity research","hq_country":"United States"},
    {"name":"CrowdStrike","slug":"crowdstrike","aliases":["CrowdStrike"],"sector":"Cybersecurity","hq_country":"United States"},
    {"name":"ESET","slug":"eset","aliases":["ESET"],"sector":"Cybersecurity","hq_country":"Slovakia"},
    {"name":"Kaspersky","slug":"kaspersky","aliases":["Kaspersky"],"sector":"Cybersecurity","hq_country":"Russia"},
    {"name":"Qualcomm","slug":"qualcomm","aliases":["Qualcomm"],"sector":"Semiconductors","hq_country":"United States"},
    {"name":"NVIDIA","slug":"nvidia","aliases":["NVIDIA"],"sector":"Semiconductors","hq_country":"United States"},
    {"name":"AMD","slug":"amd","aliases":["AMD"],"sector":"Semiconductors","hq_country":"United States"},
    {"name":"Intel","slug":"intel","aliases":["Intel"],"sector":"Semiconductors","hq_country":"United States"},
    {"name":"Dell","slug":"dell","aliases":["Dell","Dell Technologies"],"sector":"Technology","hq_country":"United States"},
    {"name":"HP","slug":"hp","aliases":["HP Inc.","Hewlett Packard Enterprise","HPE"],"sector":"Technology","hq_country":"United States"},
    {"name":"Lenovo","slug":"lenovo","aliases":["Lenovo"],"sector":"Technology","hq_country":"China"},
    {"name":"Mandiant","slug":"mandiant","aliases":["Mandiant"],"sector":"Cybersecurity research","hq_country":"United States"},
    {"name":"Leonardo","slug":"leonardo","aliases":["Leonardo S.p.A.","Leonardo SpA","Leonardo"],"sector":"Aerospace / Defence","hq_country":"Italy"},
    {"name":"Enel","slug":"enel","aliases":["Enel"],"sector":"Energy","hq_country":"Italy"},
    {"name":"Telecom Italia","slug":"telecom-italia","aliases":["Telecom Italia","TIM"],"sector":"Telecommunications","hq_country":"Italy"},
    {"name":"Vodafone","slug":"vodafone","aliases":["Vodafone"],"sector":"Telecommunications","hq_country":"United Kingdom"},
    {"name":"Orange","slug":"orange","aliases":["Orange Cyberdefense","Orange"],"sector":"Telecommunications","hq_country":"France"},
    {"name":"Airbus","slug":"airbus","aliases":["Airbus"],"sector":"Aerospace / Defence","hq_country":"Netherlands"},
    {"name":"Thales","slug":"thales","aliases":["Thales"],"sector":"Aerospace / Defence","hq_country":"France"},
    {"name":"Lockheed Martin","slug":"lockheed-martin","aliases":["Lockheed Martin"],"sector":"Aerospace / Defence","hq_country":"United States"},
    {"name":"BAE Systems","slug":"bae-systems","aliases":["BAE Systems"],"sector":"Aerospace / Defence","hq_country":"United Kingdom"},
    {"name":"JPMorgan Chase","slug":"jpmorgan-chase","aliases":["JPMorgan Chase","J.P. Morgan"],"sector":"Financial services","hq_country":"United States"},
    {"name":"Bank of America","slug":"bank-of-america","aliases":["Bank of America"],"sector":"Financial services","hq_country":"United States"},
    {"name":"Santander","slug":"santander","aliases":["Banco Santander","Santander"],"sector":"Financial services","hq_country":"Spain"},
    {"name":"ING","slug":"ing","aliases":["ING Group","ING Bank"],"sector":"Financial services","hq_country":"Netherlands"},
]
COUNTRIES = [
    ("Italy","IT",["Italy","Italia","Italian"]),("United States","US",["United States","U.S.","USA"]),
    ("United Kingdom","GB",["United Kingdom","UK","Britain"]),("Germany","DE",["Germany","German"]),
    ("France","FR",["France","French"]),("Spain","ES",["Spain","Spanish"]),("Netherlands","NL",["Netherlands","Dutch"]),
    ("Switzerland","CH",["Switzerland","Swiss"]),("Poland","PL",["Poland","Polish"]),("Ukraine","UA",["Ukraine","Ukrainian"]),
    ("Russia","RU",["Russia","Russian"]),("China","CN",["China","Chinese"]),("Japan","JP",["Japan","Japanese"]),
    ("India","IN",["India","Indian"]),("Australia","AU",["Australia","Australian"]),("Canada","CA",["Canada","Canadian"]),
    ("Brazil","BR",["Brazil","Brazilian"]),("Israel","IL",["Israel","Israeli"]),("Iran","IR",["Iran","Iranian"]),
    ("Turkey","TR",["Turkey","Türkiye","Turkish"]),("Sweden","SE",["Sweden","Swedish"]),("Norway","NO",["Norway","Norwegian"]),
    ("Finland","FI",["Finland","Finnish"]),("Denmark","DK",["Denmark","Danish"]),("Belgium","BE",["Belgium","Belgian"]),
    ("Romania","RO",["Romania","Romanian"]),("Czechia","CZ",["Czechia","Czech Republic"]),("South Korea","KR",["South Korea"]),
    ("Taiwan","TW",["Taiwan"]),("Singapore","SG",["Singapore"]),("Estonia","EE",["Estonia","Estonian"]),
]
def _db():
    db=SessionLocal()
    try: yield db
    finally: db.close()

@lru_cache(maxsize=1024)
def _pattern(value):
    return re.compile(r"(?<![A-Za-z0-9])"+re.escape(value)+r"(?![A-Za-z0-9])",re.I)

def _events(db, limit=5000):
    return db.scalars(select(Event).order_by(Event.published_at.desc().nullslast(),Event.collected_at.desc()).limit(limit)).all()

_SNAPSHOT_LOCK = RLock()
_SNAPSHOT = {"expires": 0.0, "events": None, "organizations": None, "countries": None}

def _intel_snapshot(db):
    """Reuse the bounded 5,000-event analysis for a short TTL across dashboard endpoints."""
    now = time.monotonic()
    with _SNAPSHOT_LOCK:
        if now < _SNAPSHOT["expires"] and _SNAPSHOT["events"] is not None:
            return _SNAPSHOT["events"], copy.deepcopy(_SNAPSHOT["organizations"]), copy.deepcopy(_SNAPSHOT["countries"])
        events = _events(db)
        organizations = _organization_records(db, events)
        countries = _country_records(db, events)
        _SNAPSHOT.update({
            "expires": now + 60.0, "events": events,
            "organizations": organizations, "countries": countries,
        })
        return events, copy.deepcopy(organizations), copy.deepcopy(countries)

AMBIGUOUS_ORG_ALIASES = {"apple","orange","sap","hp","amd","intel","ibm","ing","dell","amazon","leonardo"}
SECURITY_CONTEXT = re.compile(
    r"\b(cve|vulnerab|security|cyber|breach|compromis|attack|malware|ransomware|exploit|patch|advisory|"
    r"firmware|software|affected|threat|incident|phishing|zero.day|update|ios|macos|windows|linux)\b", re.I
)
AFFECTED_CONTEXT = re.compile(
    r"\b(victim|breached|compromised|targeted|attack(ed)? on|intrusion at|ransomware at|"
    r"data breach at|customer data|affected organization)\b", re.I
)
VENDOR_CONTEXT = re.compile(
    r"\b(vendor|product|affected products?|firmware|software|security update|patch|CVE-)\b", re.I
)

def _matches(text, aliases):
    text = text or ""
    has_security_context = bool(SECURITY_CONTEXT.search(text))
    found = []
    for alias in aliases:
        if alias.lower() in AMBIGUOUS_ORG_ALIASES and not has_security_context:
            continue
        if _pattern(alias).search(text):
            found.append(alias)
    return found

def _organization_evidence(event, aliases):
    fields = [("title", event.title or ""), ("summary", event.summary or ""), ("source", event.source_name or "")]
    evidence = []
    cisa_vendor = None
    if "CISA KEV" in (event.source_name or ""):
        cisa_vendor = (event.summary or "").split(" / ", 1)[0].split(" — ", 1)[0].strip()
    for field, value in fields:
        for alias in aliases:
            match = _pattern(alias).search(value)
            if not match:
                continue
            if alias.lower() in AMBIGUOUS_ORG_ALIASES and not SECURITY_CONTEXT.search(value):
                continue
            start, end = match.span()
            excerpt = value[max(0, start-90):min(len(value), end+110)].replace("\n", " ")
            structured_vendor = bool(cisa_vendor and field == "summary" and alias.lower() == cisa_vendor.lower())
            if field == "source":
                role = "publisher_or_researcher"
            elif structured_vendor:
                role = "structured_vendor"
            elif AFFECTED_CONTEXT.search(excerpt):
                role = "potentially_affected_entity"
            elif VENDOR_CONTEXT.search(excerpt):
                role = "vendor_or_product_context"
            else:
                role = "contextual_mention"
            confidence = 95 if structured_vendor else 80 if field == "title" and len(alias) > 5 else 65
            if alias.lower() in AMBIGUOUS_ORG_ALIASES:
                confidence = min(confidence, 55)
            evidence.append({
                "alias": alias, "field": field, "excerpt": excerpt[:260], "role": role,
                "confidence": confidence,
                "confidence_label": "high" if confidence >= 80 else "medium" if confidence >= 60 else "low",
                "start": start, "end": end,
            })
            if len(evidence) >= 12:
                return evidence
    return evidence

def _publisher_country(source_name):
    source=(source_name or "").lower()
    known=[("cert-eu","European Union"),("cert.europa.eu","European Union"),("ncsc-nl","Netherlands"),("uk ncsc","United Kingdom"),("ncsc uk","United Kingdom"),
        ("cert-bund","Germany"),("bsi","Germany"),("cert polska","Poland"),("cert.pl","Poland"),
        ("cert-fr","France"),("cert.it","Italy"),("csirt italia","Italy"),("csirt-italia","Italy"),
        ("cert.ro","Romania"),("cert.ro","Romania"),("cert.at","Austria"),("cert.be","Belgium"),
        ("cert.se","Sweden"),("cert-fi","Finland"),("cert.pt","Portugal"),("cert.cz","Czechia")]
    return next((country for marker,country in known if marker in source),None)

def _event_dict(e):
    return {"id":e.id,"title":e.title,"summary":(e.summary or "")[:1600],"url":e.url,"source":e.source_name,
        "publisher_country":_publisher_country(e.source_name),
        "country_association":"text_mention_only",
        "category":e.category,"severity":e.cvss_severity or e.severity,"cvss_score":e.cvss_score,
        "epss_score":e.epss_score,"published_at":e.published_at,"external_id":e.external_id}

def _monthly_activity(matched_events):
    buckets={}
    for event in matched_events:
        observed=event.published_at or event.collected_at
        if observed is None:continue
        month=observed.strftime("%Y-%m")
        row=buckets.setdefault(month,{"month":month,"events":0,"vulnerabilities":0,"critical":0})
        row["events"]+=1
        if event.category=="vulnerability":row["vulnerabilities"]+=1
        if (event.cvss_severity or event.severity or "").lower()=="critical":row["critical"]+=1
    return sorted(buckets.values(),key=lambda x:x["month"])[-18:]

def _organization_records(db, events):
    result=[]
    catalog=[{**x,"entity_type":"organization","classification_status":"curated"} for x in ORGANIZATIONS]
    custom_rows = db.execute(text("SELECT name,slug,aliases_json,sector,hq_country,description,domains_json FROM org_intel_custom_organizations WHERE enabled=TRUE")).mappings().all()
    for row in custom_rows:
        try: aliases = json.loads(row["aliases_json"] or "[]")
        except (TypeError, ValueError): aliases = [row["name"]]
        catalog.append({"name":row["name"],"slug":row["slug"],"aliases":aliases or [row["name"]],"sector":row["sector"],"hq_country":row["hq_country"],"description":row["description"],"domains":json.loads(row["domains_json"] or "[]"),"entity_type":"organization","classification_status":"user_managed"})
    known_slugs={x["slug"] for x in catalog}
    # CISA KEV provides a structured vendorProject field in its public feed summary.
    # Add vendors not yet in the curated catalogue without guessing their sector or HQ.
    for event in events:
        if "CISA KEV" not in (event.source_name or ""): continue
        vendor=(event.summary or "").split(" / ",1)[0].split(" — ",1)[0].strip()
        if not vendor or len(vendor)>100 or vendor.lower() in {"unknown","n/a","none"}: continue
        slug=re.sub(r"[^a-z0-9]+","-",vendor.lower()).strip("-")
        if slug and slug not in known_slugs:
            catalog.append({"name":vendor,"slug":slug,"aliases":[vendor],"sector":"Unclassified","hq_country":None,
                "entity_type":"unclassified_vendor_or_product","classification_status":"review_required"})
            known_slugs.add(slug)
    for org in catalog:
        matched=[]
        for e in events:
            evidence=_organization_evidence(e,org["aliases"])
            if evidence: matched.append((e,evidence))
        if not matched and org.get("classification_status") != "user_managed": continue
        cves=sorted({e.external_id.upper() for e,_ in matched if e.external_id and re.fullmatch(r"CVE-\d{4}-\d{4,}",e.external_id,re.I)})
        role_counts=Counter(item["role"] for _,items in matched for item in items)
        high_confidence=sum(1 for _,items in matched if any(x["confidence_label"]=="high" for x in items))
        potentially_affected=sum(1 for _,items in matched if any(x["role"]=="potentially_affected_entity" for x in items))
        result.append({**org,"entity_type":org.get("entity_type","organization"),
            "classification_status":org.get("classification_status","curated"),
            "event_count":len(matched),"vulnerability_count":sum(1 for e,_ in matched if e.category=="vulnerability"),
            "critical_count":sum(1 for e,_ in matched if (e.cvss_severity or e.severity or "").lower()=="critical"),
            "cves":cves[:30],"last_seen":max((e.published_at or e.collected_at for e,_ in matched),default=None),
            "matched_aliases":sorted({item["alias"] for _,items in matched for item in items}),
            "role_counts":dict(role_counts),"high_confidence_event_count":high_confidence,
            "potentially_affected_event_count":potentially_affected,
            "event_ids":[e.id for e,_ in matched],"monthly_activity":_monthly_activity([e for e,_ in matched]),
            "events":[{**_event_dict(e),"organization_evidence":items} for e,items in matched[:30]]})
    return result

def _country_records(db, events):
    result=[]
    country_catalog = list(COUNTRIES)
    custom_rows = db.execute(text("SELECT name,iso_code,aliases_json FROM org_intel_custom_countries WHERE enabled=TRUE")).mappings().all()
    known_codes = {code for _, code, _ in country_catalog}
    for row in custom_rows:
        if row["iso_code"] not in known_codes:
            try: aliases = json.loads(row["aliases_json"] or "[]")
            except (TypeError, ValueError): aliases = [row["name"]]
            country_catalog.append((row["name"], row["iso_code"], aliases or [row["name"]]))
    for name,code,aliases in country_catalog:
        matched=[]
        for e in events:
            evidence=[]
            for field,value in [("title",e.title or ""),("summary",e.summary or ""),("source",e.source_name or "")]:
                for alias in aliases:
                    match=_pattern(alias).search(value)
                    if match:
                        start,end=match.span()
                        excerpt=value[max(0,start-90):min(len(value),end+110)].replace("\n"," ")
                        evidence.append({"term":alias,"field":field,"excerpt":excerpt[:260],"start":start,"end":end})
            if evidence: matched.append((e,evidence))
        is_custom = code not in {item[1] for item in COUNTRIES}
        if not matched and not is_custom: continue
        publisher_counts=Counter(_publisher_country(e.source_name) for e,_ in matched if _publisher_country(e.source_name))
        result.append({"name":name,"code":code,"mention_count":len(matched),"classification_status":"user_managed" if is_custom else "curated",
            "publisher_country_breakdown":dict(publisher_counts),
            "vulnerability_count":sum(1 for e,_ in matched if e.category=="vulnerability"),
            "critical_count":sum(1 for e,_ in matched if (e.cvss_severity or e.severity or "").lower()=="critical"),
            "last_seen":max((e.published_at or e.collected_at for e,_ in matched),default=None),
            "matched_terms":sorted({item["term"] for _,items in matched for item in items}),
            "event_ids":[e.id for e,_ in matched],"monthly_activity":_monthly_activity([e for e,_ in matched]),
            "events":[{**_event_dict(e),"country_evidence":items} for e,items in matched[:30]]})
    return result

@router.get("/overview")
def overview(db:Session=Depends(_db)):
    events,orgs,countries=_intel_snapshot(db)
    return {"events_analyzed":len(events),"organizations_detected":len(orgs),"countries_detected":len(countries),
        "organization_mentions":sum(x["event_count"] for x in orgs),"country_mentions":sum(x["mention_count"] for x in countries),
        "top_organizations":[{k:v for k,v in x.items() if k!="event_ids"} for x in sorted(orgs,key=lambda x:(x["event_count"],x["critical_count"]),reverse=True)[:10]],
        "top_countries":[{k:v for k,v in x.items() if k!="event_ids"} for x in sorted(countries,key=lambda x:(x["mention_count"],x["critical_count"]),reverse=True)[:10]],
        "methodology":"Deterministic aliases and country-name mentions in the latest 5,000 public event records. Organization evidence includes field-level excerpts, heuristic mention roles and confidence labels; ambiguous aliases are context-gated. Country matches remain text mentions. Neither indicates confirmed victims, attack origins or geopolitical attribution."}

@router.get("/organizations")
def organizations(q:str|None=Query(None,max_length=120),country:str|None=None,sector:str|None=None,
                  limit:int=Query(100,ge=1,le=200),db:Session=Depends(_db)):
    _,rows,_=_intel_snapshot(db)
    if q: rows=[x for x in rows if q.lower() in (x["name"]+" "+" ".join(x["aliases"])).lower()]
    if country: rows=[x for x in rows if (x["hq_country"] or "").lower()==country.lower()]
    if sector: rows=[x for x in rows if x["sector"].lower()==sector.lower()]
    return [{k:v for k,v in x.items() if k!="event_ids"} for x in sorted(rows,key=lambda x:(x["event_count"],x["critical_count"]),reverse=True)[:limit]]

@router.get("/organizations/{slug}")
def organization_profile(slug:str,db:Session=Depends(_db)):
    _,rows,_=_intel_snapshot(db)
    org=next((x for x in rows if x["slug"]==slug),None)
    if not org:return {"error":"Organization not found in current intelligence corpus","slug":slug}
    event_ids=org["event_ids"]
    correlations=db.scalars(select(IntelligenceCorrelation).where(IntelligenceCorrelation.event_id.in_(event_ids)).limit(500)).all() if event_ids else []
    ioc_ids=sorted({x.ioc_id for x in correlations if x.ioc_id})
    attack_ids=sorted({x.attack_object_id for x in correlations if x.attack_object_id})
    iocs=db.scalars(select(IOC).where(IOC.id.in_(ioc_ids)).limit(100)).all() if ioc_ids else []
    attack=db.scalars(select(AttackObject).where(AttackObject.id.in_(attack_ids)).limit(100)).all() if attack_ids else []
    org.pop("event_ids",None)
    org["related_iocs"]=[{"value":x.ioc_value,"type":x.ioc_type,"source":x.source_name,"reputation_score":x.reputation_score,"reference":x.reference} for x in iocs]
    org["related_attack_objects"]=[{"name":x.name,"type":x.object_type,"external_id":x.external_id,"url":x.url} for x in attack]
    org["correlation_note"]="Only stored evidence-backed correlations linked to matched event records are shown; no organization compromise or actor attribution is asserted."
    return org

@router.get("/countries")
def countries(q:str|None=Query(None,max_length=120),limit:int=Query(100,ge=1,le=200),db:Session=Depends(_db)):
    _,_,rows=_intel_snapshot(db)
    if q: rows=[x for x in rows if q.lower() in x["name"].lower() or q.lower()==x["code"].lower()]
    return [{k:v for k,v in x.items() if k!="event_ids"} for x in sorted(rows,key=lambda x:(x["mention_count"],x["critical_count"]),reverse=True)[:limit]]

@router.get("/countries/{code}")
def country_profile(code:str,db:Session=Depends(_db)):
    _,_,rows=_intel_snapshot(db)
    row=next((x for x in rows if x["code"].lower()==code.lower() or x["name"].lower()==code.lower()),None)
    if not row:return {"error":"Country not found in current intelligence corpus","code":code}
    # Organizations mentioned in the same event corpus are presented as co-mentions only.
    events,orgs,_=_intel_snapshot(db)
    event_ids=set(row["event_ids"])
    co_mentioned=[]
    for org in orgs:
        co_mentions=len(event_ids.intersection(org["event_ids"]))
        if co_mentions:
            co_mentioned.append({"name":org["name"],"slug":org["slug"],"sector":org["sector"],
                "co_mention_count":co_mentions,"hq_country":org["hq_country"]})
    row.pop("event_ids",None)
    row["organizations_co_mentioned"]=sorted(co_mentioned,key=lambda x:x["co_mention_count"],reverse=True)[:20]
    row["interpretation"]="Country-name mention only. It does not identify the victim's location, attacker origin, hosting location or operational jurisdiction."
    return row
