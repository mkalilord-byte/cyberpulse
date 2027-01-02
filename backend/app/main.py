from contextlib import asynccontextmanager
from pathlib import Path
from alembic import command
from alembic.config import Config
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import re
import json
import os
import asyncio
from fastapi import FastAPI, Depends, Query, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, func, or_, text
from sqlalchemy.orm import Session
from .db import SessionLocal, engine
from .models import Event, CollectorRun, CollectorRuntime, AttackObject, AttackRelationship, IOC, IOCSourceObservation, IntelligenceCorrelation
from .ioc_lifecycle import classify_ioc_lifecycle
from .intelligence import router as intelligence_router
from .fusion import router as fusion_router
from .org_intel import router as org_intel_router
from .analysis import router as analysis_router
from .strategic_risk import router as strategic_risk_router
from .risk_delta import router as risk_delta_router
from .advanced_intel import router as advanced_intel_router
from .taxii import router as taxii_router
from .integrations import router as integrations_router
from .operations import router as operations_router
from .investigations import router as investigations_router
from .watchlists import router as watchlists_router
from .external_surface import router as external_surface_router
from .managed_intel import router as managed_intel_router
from .knowledge_graph import router as knowledge_graph_router
from .actor_intel import router as actor_intel_router
from .exposure_threat import router as exposure_threat_router
from .response_cases import router as response_cases_router
from .risk_posture import router as risk_posture_router
from .data_quality import assess_data_quality

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # All schema changes are versioned and executed by one migration owner (the API).
    # The collector waits for API health and only validates the resulting schema.
    backend_dir = Path(__file__).resolve().parents[1]
    migration_config = Config(str(backend_dir / "alembic.ini"))
    migration_config.set_main_option("script_location", str(backend_dir / "migrations"))
    # Multiple API workers or test clients can start together. Serialize the
    # migration owner so concurrent startups cannot apply the same revision.
    if engine.dialect.name == "postgresql":
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as lock_connection:
            lock_connection.execute(text("SELECT pg_advisory_lock(7410923)"))
            try:
                command.upgrade(migration_config, "head")
            finally:
                lock_connection.execute(text("SELECT pg_advisory_unlock(7410923)"))
    else:
        command.upgrade(migration_config, "head")
    async def refresh_graph_loop():
        from .knowledge_graph import build_graph
        def refresh_once():
            db = SessionLocal()
            try:
                build_graph(db)
            except Exception:
                import logging
                logging.getLogger(__name__).exception("Scheduled intelligence graph refresh failed")
                db.rollback()
            finally:
                db.close()
        while True:
            await asyncio.to_thread(refresh_once)
            await asyncio.sleep(max(900, int(os.getenv("GRAPH_REFRESH_INTERVAL_SECONDS", "3600"))))

    graph_task = asyncio.create_task(refresh_graph_loop())
    yield
    graph_task.cancel()
    try:
        await graph_task
    except asyncio.CancelledError:
        pass

app = FastAPI(title="CyberPulse API", version="0.5.0", lifespan=lifespan)
app.include_router(intelligence_router)
app.include_router(fusion_router)
app.include_router(org_intel_router)
app.include_router(analysis_router)
app.include_router(strategic_risk_router)
app.include_router(risk_delta_router)
app.include_router(advanced_intel_router)
app.include_router(taxii_router)
app.include_router(integrations_router)
app.include_router(operations_router)
app.include_router(investigations_router)
app.include_router(watchlists_router)
app.include_router(external_surface_router)
app.include_router(managed_intel_router)
app.include_router(knowledge_graph_router)
app.include_router(actor_intel_router)
app.include_router(exposure_threat_router)
app.include_router(response_cases_router)
app.include_router(risk_posture_router)

# Same-origin is the default. Cross-origin browser access must be explicitly allowlisted.
cors_origins = [x.strip() for x in os.getenv("CORS_ORIGINS", "").split(",") if x.strip()]
if cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=cors_origins,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"], allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-Management-Token", "X-Watchlists-Token", "X-Response-Cases-Token", "X-Response-Actor"],
        allow_credentials=False, max_age=600)

@app.middleware("http")
async def security_headers_and_request_limits(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > int(os.getenv("MAX_REQUEST_BODY_BYTES", "1048576")):
                from fastapi.responses import JSONResponse
                return JSONResponse(status_code=413, content={"detail": "Request body too large"})
        except ValueError:
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    try:
        del response.headers["server"]
    except KeyError:
        pass
    return response


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def risk_assessment(event):
    """CyberPulse heuristic; only observed inputs contribute to the normalized score."""
    factors = {}
    if event.cvss_score is not None:
        factors["cvss"] = max(0.0, min(100.0, float(event.cvss_score) * 10.0))
    if event.epss_score is not None:
        factors["epss"] = max(0.0, min(100.0, float(event.epss_score) * 100.0))
    if "CISA KEV" in (event.source_name or ""):
        factors["kev"] = 100.0
    text_value = f"{event.title or ''} {event.summary or ''}".lower()
    if any(term in text_value for term in ("knownransomwarecampaignuse: known", "ransomware use: known", "ransomware campaign")):
        factors["ransomware"] = 100.0
    weights = {"cvss": 0.25, "epss": 0.35, "kev": 0.25, "ransomware": 0.15}
    available_weight = sum(weights[k] for k in factors)
    if not available_weight:
        return {"score": None, "level": "unassessed", "coverage": 0, "factors": factors}
    score = sum(factors[k] * weights[k] for k in factors) / available_weight
    coverage = round(available_weight * 100)
    level = "informational" if score < 25 else "low" if score < 50 else "medium" if score < 70 else "high" if score < 85 else "critical"
    return {"score": round(score, 1), "level": level, "coverage": coverage, "factors": factors}


@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "service": "cyberpulse-api", "database": "connected", "timestamp": datetime.now(timezone.utc)}


@app.get("/api/summary")
def summary(db: Session = Depends(get_db)):
    now = datetime.now(ZoneInfo("Europe/Rome"))
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    day_start = midnight.astimezone(timezone.utc)
    day_end = (midnight + timedelta(days=1)).astimezone(timezone.utc)
    total = db.scalar(select(func.count(Event.id))) or 0
    published_today = db.scalar(select(func.count(Event.id)).where(Event.published_at >= day_start, Event.published_at < day_end)) or 0
    kev = db.scalar(select(func.count(Event.id)).where(Event.source_name.like("%CISA KEV%"))) or 0
    source_rows = db.scalars(select(Event.source_name).distinct()).all()
    sources = len({name.strip() for value in source_rows for name in value.split(" | ") if name.strip()})
    return {"total_events": total, "published_today": published_today, "kev_entries": kev, "connected_sources": sources}


@app.get("/api/health/collectors")
def collector_health(db: Session = Depends(get_db)):
    latest = db.scalars(select(CollectorRun).order_by(CollectorRun.started_at.desc()).limit(500)).all()
    grouped = {}
    for run in latest:
        if run.source_name not in grouped:
            grouped[run.source_name] = {
                "source": run.source_name, "status": run.status,
                "last_started_at": run.started_at, "last_finished_at": run.finished_at,
                "items_before": run.items_before, "items_after": run.items_after,
                "last_error": run.error,
            }
    return {"sources": list(grouped.values()), "runs_considered": len(latest)}

@app.get("/api/health/collector-runtime")
def collector_runtime_health(db: Session = Depends(get_db)):
    """Runtime heartbeat, cycle summary, source freshness and database inventory."""
    now = datetime.now(timezone.utc)
    interval = max(300, int(os.getenv("COLLECTOR_INTERVAL_SECONDS", "900")))
    runtime = db.get(CollectorRuntime, 1)
    latest = db.scalars(select(CollectorRun).order_by(CollectorRun.started_at.desc()).limit(1000)).all()
    latest_by_source = {}
    for run in latest:
        latest_by_source.setdefault(run.source_name, run)

    expected = [
        "CISA Known Exploited Vulnerabilities", "Exploit-DB",
        "NVD and FIRST EPSS enrichment", "Priority vulnerability alert evaluation",
        "RSS threat news", "MITRE ATT&CK Enterprise", "TAXII 2.1",
        "ThreatFox", "URLhaus", "MalwareBazaar", "IOC reputation scoring",
        "Intelligence correlation rebuild", "IOC and campaign alert evaluation",
        "Strategic Cyber Risk snapshot",
        "Campaign Alerting and Early Warning", "Alert channel retry",
        "Cyber Threat Early Warning assessment", "Entity-level Threat Early Warning",
    ]
    source_rows = []
    for name in expected:
        run = latest_by_source.get(name)
        if run is None:
            status = "awaiting_first_run"
            age_seconds = None
        else:
            age_seconds = max(0, int((now - (run.finished_at or run.started_at)).total_seconds()))
            status = run.status
            if age_seconds > interval * 2 and status not in {"running"}:
                status = "stale"
        source_rows.append({
            "name": name, "status": status,
            "last_started_at": run.started_at if run else None,
            "last_finished_at": run.finished_at if run else None,
            "age_seconds": age_seconds,
            "items_before": run.items_before if run else None,
            "items_after": run.items_after if run else None,
            "items_added": max(0, (run.items_after - run.items_before)) if run else None,
            "last_error": run.error if run else None,
        })

    # Include dynamically registered sources (for example individual RSS feeds)
    # so a partial feed outage is visible instead of hidden behind the aggregate RSS job.
    expected_names = set(expected)
    for name, run in sorted(latest_by_source.items()):
        if name in expected_names:
            continue
        age_seconds = max(0, int((now - (run.finished_at or run.started_at)).total_seconds()))
        status = run.status
        if age_seconds > interval * 2 and status not in {"running"}:
            status = "stale"
        source_rows.append({
            "name": name, "status": status,
            "last_started_at": run.started_at,
            "last_finished_at": run.finished_at,
            "age_seconds": age_seconds,
            "items_before": run.items_before,
            "items_after": run.items_after,
            "items_added": max(0, (run.items_after - run.items_before)),
            "last_error": run.error,
        })

    if runtime is None:
        runtime_payload = {
            "status": "not_started", "heartbeat_at": None, "heartbeat_age_seconds": None,
            "process_started_at": None, "cycle_started_at": None, "cycle_finished_at": None,
            "next_cycle_at": None, "cycle_number": 0, "consecutive_failures": 0,
            "last_error": None, "last_cycle_duration_seconds": None,
            "successful_sources": 0, "failed_sources": 0, "skipped_sources": 0,
        }
    else:
        heartbeat_age = max(0, int((now - runtime.heartbeat_at).total_seconds())) if runtime.heartbeat_at else None
        runtime_status = runtime.status
        if heartbeat_age is not None and heartbeat_age > 180:
            runtime_status = "heartbeat_stale"
        runtime_payload = {
            "status": runtime_status, "heartbeat_at": runtime.heartbeat_at,
            "heartbeat_age_seconds": heartbeat_age, "process_started_at": runtime.process_started_at,
            "cycle_started_at": runtime.cycle_started_at, "cycle_finished_at": runtime.cycle_finished_at,
            "next_cycle_at": runtime.next_cycle_at, "cycle_number": runtime.cycle_number,
            "consecutive_failures": runtime.consecutive_failures, "last_error": runtime.last_error,
            "last_cycle_duration_seconds": runtime.last_cycle_duration_seconds,
            "successful_sources": runtime.successful_sources, "failed_sources": runtime.failed_sources,
            "skipped_sources": runtime.skipped_sources,
        }

    inventory = {
        "events": db.scalar(select(func.count(Event.id))) or 0,
        "iocs": db.scalar(select(func.count(IOC.id))) or 0,
        "attack_objects": db.scalar(select(func.count(AttackObject.id))) or 0,
        "collector_runs": db.scalar(select(func.count(CollectorRun.id))) or 0,
    }
    vulnerability_total = db.scalar(select(func.count(Event.id)).where(Event.category == "vulnerability")) or 0
    vulnerability_cvss = db.scalar(select(func.count(Event.id)).where(Event.category == "vulnerability", Event.cvss_score.is_not(None))) or 0
    vulnerability_epss = db.scalar(select(func.count(Event.id)).where(Event.category == "vulnerability", Event.epss_score.is_not(None))) or 0
    event_missing_published = db.scalar(select(func.count(Event.id)).where(Event.published_at.is_(None))) or 0
    ioc_scored = db.scalar(select(func.count(IOC.id)).where(IOC.reputation_score.is_not(None))) or 0
    ioc_fresh = db.scalar(select(func.count(IOC.id)).where(func.coalesce(IOC.last_seen, IOC.first_seen, IOC.updated_at) >= now - timedelta(days=30))) or 0
    quality = {
        "events_missing_published_at": event_missing_published,
        "events_published_at_coverage": round(100 * (inventory["events"] - event_missing_published) / inventory["events"], 1) if inventory["events"] else None,
        "vulnerabilities_total": vulnerability_total,
        "vulnerabilities_with_cvss": vulnerability_cvss,
        "vulnerabilities_cvss_coverage": round(100 * vulnerability_cvss / vulnerability_total, 1) if vulnerability_total else None,
        "vulnerabilities_with_epss": vulnerability_epss,
        "vulnerabilities_epss_coverage": round(100 * vulnerability_epss / vulnerability_total, 1) if vulnerability_total else None,
        "iocs_scored": ioc_scored,
        "iocs_scoring_coverage": round(100 * ioc_scored / inventory["iocs"], 1) if inventory["iocs"] else None,
        "iocs_fresh_30d": ioc_fresh,
        "iocs_freshness_coverage": round(100 * ioc_fresh / inventory["iocs"], 1) if inventory["iocs"] else None,
    }
    quality["assessment"] = assess_data_quality(quality, source_rows)
    status_values = [x["status"] for x in source_rows]
    return {
        "runtime": runtime_payload,
        "database": {"status": "connected", "inventory": inventory},
        "sources": source_rows,
        "source_summary": {
            "total": len(source_rows),
            "success": status_values.count("success"),
            "failed": status_values.count("failed"),
            "skipped": status_values.count("skipped"),
            "stale": status_values.count("stale"),
            "awaiting_first_run": status_values.count("awaiting_first_run"),
        },
        "collector_interval_seconds": interval,
        "checked_at": now,
        "diagnostics": [
            "No runtime row: collector has not completed database initialization or is using a different database.",
            "Heartbeat stale: collector process may be stopped, blocked or unable to persist telemetry.",
            "No source runs: inspect collector startup logs and verify DATABASE_URL points to the same PostgreSQL database as the API.",
        ],
    }


@app.get("/api/sources")
def sources(db: Session = Depends(get_db)):
    latest = db.scalars(select(CollectorRun).order_by(CollectorRun.started_at.desc()).limit(500)).all()
    result = {}
    for run in latest:
        if run.source_name not in result:
            result[run.source_name] = {
                "name": run.source_name, "status": run.status,
                "last_run": run.started_at, "last_success": run.finished_at if run.status == "success" else None,
                "last_error": run.error,
            }
        elif result[run.source_name]["last_success"] is None and run.status == "success":
            result[run.source_name]["last_success"] = run.finished_at
    return list(result.values())


@app.get("/api/sources/{source_name}/runs")
def source_runs(source_name: str, limit: int = Query(30, ge=1, le=200), db: Session = Depends(get_db)):
    rows = db.scalars(select(CollectorRun).where(CollectorRun.source_name == source_name).order_by(CollectorRun.started_at.desc()).limit(limit)).all()
    return [{"id": r.id, "status": r.status, "started_at": r.started_at, "finished_at": r.finished_at, "items_before": r.items_before, "items_after": r.items_after, "error": r.error} for r in rows]


@app.get("/api/events")
def events(
    category: str | None = None, source: str | None = None, severity: str | None = None,
    q: str | None = Query(None, max_length=200),
    company: str | None = Query(None, max_length=120),
    country: str | None = Query(None, max_length=120),
    from_date: date | None = None, to_date: date | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0), db: Session = Depends(get_db),
):
    stmt = select(Event)
    if category and category != "all":
        stmt = stmt.where(Event.category == category)
    if source:
        stmt = stmt.where(Event.source_name.ilike(f"%{source}%"))
    if severity:
        stmt = stmt.where(func.lower(func.coalesce(Event.cvss_severity, Event.severity)) == severity.lower())
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(or_(Event.title.ilike(pattern), Event.summary.ilike(pattern), Event.external_id.ilike(pattern)))
    # These are mention-based filters, not verified attribution or geolocation.
    if company and company.strip():
        pattern = f"%{company.strip()}%"
        stmt = stmt.where(or_(Event.title.ilike(pattern), Event.summary.ilike(pattern), Event.source_name.ilike(pattern)))
    if country and country.strip():
        pattern = f"%{country.strip()}%"
        stmt = stmt.where(or_(Event.title.ilike(pattern), Event.summary.ilike(pattern), Event.source_name.ilike(pattern)))
    local_tz = ZoneInfo("Europe/Rome")
    if from_date:
        stmt = stmt.where(Event.published_at >= datetime.combine(from_date, datetime.min.time(), local_tz).astimezone(timezone.utc))
    if to_date:
        end = datetime.combine(to_date + timedelta(days=1), datetime.min.time(), local_tz).astimezone(timezone.utc)
        stmt = stmt.where(Event.published_at < end)
    rows = db.scalars(stmt.order_by(Event.published_at.desc().nullslast(), Event.collected_at.desc()).limit(limit).offset(offset)).all()
    cves = set()
    for event in rows:
        cves.update(CVE_RE.findall(f"{event.title} {event.summary}"))
    correlations = {}
    for cve in cves:
        pattern = f"%{cve}%"
        correlations[cve.upper()] = db.scalar(select(func.count(Event.id)).where(or_(Event.title.ilike(pattern), Event.summary.ilike(pattern)))) or 1
    output = []
    for e in rows:
        output.append({
            "id": e.id, "source": e.source_name, "category": e.category, "title": e.title,
            "summary": e.summary, "url": e.url,
            "severity": "unknown" if "CISA KEV" in e.source_name and not e.cvss_severity else (e.cvss_severity or e.severity),
            "exploitation_status": "known_exploited" if "CISA KEV" in e.source_name else "unknown",
            "confidence": e.confidence, "published_at": e.published_at, "collected_at": e.collected_at,
            "external_id": e.external_id, "cvss_score": e.cvss_score, "cvss_severity": e.cvss_severity,
            "epss_score": e.epss_score, "epss_percentile": e.epss_percentile,
            "correlation_count": max([correlations.get(c.upper(), 1) for c in CVE_RE.findall(f"{e.title} {e.summary}")], default=1),
            "risk": risk_assessment(e),
        })
    return output


@app.get("/api/iocs/summary")
def ioc_summary(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count(IOC.id))) or 0
    by_type = db.query(IOC.ioc_type, func.count(IOC.id)).group_by(IOC.ioc_type).all()
    by_source = db.query(IOC.source_name, func.count(IOC.id)).group_by(IOC.source_name).all()
    latest = db.scalar(select(func.max(IOC.updated_at)))
    return {"total": total, "by_type": {k: v for k, v in by_type},
            "by_source": {k: v for k, v in by_source}, "last_updated": latest}


@app.get("/api/iocs")
def ioc_list(q: str | None = Query(None, max_length=300), ioc_type: str | None = None,
             source: str | None = None, malware: str | None = None,
             limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
             db: Session = Depends(get_db)):
    stmt = select(IOC)
    if ioc_type and ioc_type != "all": stmt = stmt.where(IOC.ioc_type == ioc_type)
    if source:
        stmt = stmt.where(or_(
            IOC.source_name == source,
            IOC.id.in_(select(IOCSourceObservation.ioc_id).where(
                IOCSourceObservation.source_name == source
            ))
        ))
    if malware: stmt = stmt.where(IOC.malware.ilike(f"%{malware}%"))
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(or_(IOC.ioc_value.ilike(pattern), IOC.malware.ilike(pattern),
                              IOC.threat_type.ilike(pattern), IOC.tags.ilike(pattern)))
    rows = db.scalars(stmt.order_by(IOC.last_seen.desc().nullslast(), IOC.first_seen.desc().nullslast())
                      .limit(limit).offset(offset)).all()
    return [{"id": x.id, "ioc": x.ioc_value, "type": x.ioc_type, "source": x.source_name,
             "threat_type": x.threat_type, "malware": x.malware, "confidence": x.confidence,
             "first_seen": x.first_seen, "last_seen": x.last_seen, "reference": x.reference,
             "tags": json.loads(x.tags or "[]"), "reporter": x.reporter, "updated_at": x.updated_at,
             "reputation_score": x.reputation_score, "confidence_score": x.confidence_score,
             "freshness_score": x.freshness_score, "source_count": x.source_count or 1,
             "scoring_evidence": json.loads(x.scoring_evidence or "{}"), "scoring_updated_at": x.scoring_updated_at}
            for x in rows]


@app.get("/api/intelligence/graph")
def intelligence_graph(q: str | None = Query(None, max_length=300),
                       limit: int = Query(500, ge=1, le=2000),
                       db: Session = Depends(get_db)):
    """Evidence graph with explicit IOC -> software -> actor -> campaign paths."""
    stmt = select(IntelligenceCorrelation).order_by(
        IntelligenceCorrelation.confidence.desc(), IntelligenceCorrelation.created_at.desc())
    rows = db.scalars(stmt.limit(limit)).all()
    nodes: dict[str, dict] = {}
    edges: dict[str, dict] = {}
    attack_cache: dict[int, AttackObject | None] = {}
    ioc_cache: dict[int, IOC | None] = {}
    event_cache: dict[int, Event | None] = {}

    def add_attack(obj):
        if not obj:
            return None
        key = f"attack:{obj.id}"
        nodes[key] = {"id": key, "type": obj.object_type, "label": obj.name,
            "external_id": obj.external_id, "url": obj.url, "stix_id": obj.stix_id,
            "aliases": json.loads(obj.aliases or "[]") if obj.aliases else []}
        return key

    def add_ioc(obj):
        if not obj:
            return None
        key = f"ioc:{obj.id}"
        nodes[key] = {"id": key, "type": "ioc", "label": obj.ioc_value,
            "ioc_type": obj.ioc_type, "malware": obj.malware,
            "reputation_score": obj.reputation_score, "source": obj.source_name,
            "reference": obj.reference}
        return key

    def add_edge(edge_id, source, target, relationship, confidence, evidence):
        if not source or not target or source == target:
            return
        edges[str(edge_id)] = {"id": str(edge_id), "source": source, "target": target,
            "relationship": relationship, "confidence": confidence, "evidence": evidence or {}}

    for row in rows:
        try:
            evidence = json.loads(row.evidence or "{}")
        except (TypeError, ValueError):
            evidence = {"raw": row.evidence}
        ioc = None
        attack = None
        event = None
        if row.ioc_id:
            if row.ioc_id not in ioc_cache: ioc_cache[row.ioc_id] = db.get(IOC, row.ioc_id)
            ioc = ioc_cache[row.ioc_id]
        if row.attack_object_id:
            if row.attack_object_id not in attack_cache: attack_cache[row.attack_object_id] = db.get(AttackObject, row.attack_object_id)
            attack = attack_cache[row.attack_object_id]
        if row.event_id:
            if row.event_id not in event_cache: event_cache[row.event_id] = db.get(Event, row.event_id)
            event = event_cache[row.event_id]
        ioc_key = add_ioc(ioc)
        attack_key = add_attack(attack)
        event_key = None
        if event:
            event_key = f"event:{event.id}"
            nodes[event_key] = {"id": event_key, "type": "event", "label": event.title,
                "url": event.url, "source": event.source_name, "published_at": event.published_at}
        if ioc_key and attack_key:
            add_edge(row.id, ioc_key, attack_key, row.correlation_type, row.confidence, evidence)
        elif ioc_key and event_key:
            add_edge(row.id, ioc_key, event_key, row.correlation_type, row.confidence, evidence)
        elif event_key and attack_key:
            add_edge(row.id, event_key, attack_key, row.correlation_type, row.confidence, evidence)

        # Expand provenance-bearing actor/campaign correlations into their real STIX path.
        if ioc_key and row.correlation_type in {"ioc_actor_stix_chain", "ioc_campaign_stix_chain"}:
            software_stix = evidence.get("software_stix_id")
            software = db.scalar(select(AttackObject).where(AttackObject.stix_id == software_stix)) if software_stix else None
            if software:
                software_key = add_attack(software)
                add_edge(f"{row.id}:software", ioc_key, software_key,
                    "ioc_attack_software (exact name/alias)", 85,
                    {"method": "exact_malware_family_name", "feed_malware": evidence.get("feed_malware"),
                     "matched_software": evidence.get("matched_software"),
                     "interpretation": "Exact malware-family name/alias match; not attribution."})
                if row.correlation_type == "ioc_actor_stix_chain" and attack_key:
                    rel = evidence.get("stix_relationship", {})
                    add_edge(f"{row.id}:uses", software_key, attack_key,
                        "ATT&CK uses", 75, {"method": evidence.get("method"),
                        "relationship": rel, "interpretation": evidence.get("interpretation")})
                if row.correlation_type == "ioc_campaign_stix_chain" and attack_key:
                    actor_stix = evidence.get("actor_stix_id")
                    actor = db.scalar(select(AttackObject).where(AttackObject.stix_id == actor_stix)) if actor_stix else None
                    actor_key = add_attack(actor)
                    rel = evidence.get("stix_relationship", {})
                    add_edge(f"{row.id}:uses", software_key, actor_key,
                        "ATT&CK uses", 75, {"method": evidence.get("method"),
                        "relationship": rel, "interpretation": "Published ATT&CK software-to-actor relationship."})
                    campaign_rel = evidence.get("campaign_actor_relationship", {})
                    add_edge(f"{row.id}:campaign", actor_key, attack_key,
                        "ATT&CK attributed-to", 70, {"method": "stix_attributed_to",
                        "relationship": campaign_rel, "interpretation": evidence.get("interpretation")})

    if q:
        needle = q.casefold()
        matching = {key for key, node in nodes.items()
            if any(needle in str(node.get(field) or "").casefold()
                for field in ("label", "external_id", "ioc_type", "malware", "source", "stix_id"))
            or any(needle in str(alias).casefold() for alias in node.get("aliases", []))}
        adjacent = set(matching)
        for edge in edges.values():
            if edge["source"] in matching or edge["target"] in matching:
                adjacent.update((edge["source"], edge["target"]))
        nodes = {key: value for key, value in nodes.items() if key in adjacent}
        edges = {key: value for key, value in edges.items()
            if value["source"] in nodes and value["target"] in nodes}
    return {"nodes": list(nodes.values()), "edges": list(edges.values()),
        "total_nodes": len(nodes), "total_edges": len(edges), "limit": limit,
        "note": "ATT&CK links describe published framework context. They are not attribution."}


@app.get("/api/correlations/summary")
def correlation_summary(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count(IntelligenceCorrelation.id))) or 0
    by_type = db.query(IntelligenceCorrelation.correlation_type, func.count(IntelligenceCorrelation.id)).group_by(IntelligenceCorrelation.correlation_type).all()
    return {"total": total, "by_type": {k: v for k, v in by_type}}


@app.get("/api/correlations")
def correlations(q: str | None = Query(None, max_length=300),
                 correlation_type: str | None = None,
                 limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                 db: Session = Depends(get_db)):
    stmt = select(IntelligenceCorrelation)
    if correlation_type:
        stmt = stmt.where(IntelligenceCorrelation.correlation_type == correlation_type)
    rows = db.scalars(stmt.order_by(IntelligenceCorrelation.confidence.desc(),
        IntelligenceCorrelation.created_at.desc()).limit(limit).offset(offset)).all()
    output = []
    for row in rows:
        ioc = db.get(IOC, row.ioc_id) if row.ioc_id else None
        event = db.get(Event, row.event_id) if row.event_id else None
        attack = db.get(AttackObject, row.attack_object_id) if row.attack_object_id else None
        item = {"id": row.id, "type": row.correlation_type, "confidence": row.confidence,
                "evidence": row.evidence, "ioc": ioc.ioc_value if ioc else None,
                "ioc_type": ioc.ioc_type if ioc else None, "malware": ioc.malware if ioc else None,
                "event_title": event.title if event else None, "event_url": event.url if event else None,
                "event_source": event.source_name if event else None,
                "attack_name": attack.name if attack else None, "attack_id": attack.external_id if attack else None,
                "attack_type": attack.object_type if attack else None, "attack_url": attack.url if attack else None}
        if q and not any(q.lower() in str(item.get(k) or "").lower() for k in ("ioc","malware","event_title","attack_name","attack_id","evidence")):
            continue
        output.append(item)
    return output



@app.get("/api/iocs/reputation/summary")
def ioc_reputation_summary(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count(IOC.id))) or 0
    scored = db.scalar(select(func.count(IOC.id)).where(IOC.reputation_score.isnot(None))) or 0
    high = db.scalar(select(func.count(IOC.id)).where(IOC.reputation_score >= 75)) or 0
    critical = db.scalar(select(func.count(IOC.id)).where(IOC.reputation_score >= 90)) or 0
    average = db.scalar(select(func.avg(IOC.reputation_score)))
    return {"total": total, "scored": scored, "high": high, "critical": critical,
            "average_score": round(float(average), 1) if average is not None else None}


@app.get("/api/attack/actors")
def attack_actors(q: str | None = Query(None, max_length=160), limit: int = Query(100, ge=1, le=300),
                  offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(AttackObject).where(AttackObject.object_type == "intrusion-set",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))
    if q:
        pattern = f"%{q}%"
        stmt = stmt.where(or_(AttackObject.name.ilike(pattern), AttackObject.description.ilike(pattern), AttackObject.external_id.ilike(pattern)))
    rows = db.scalars(stmt.order_by(AttackObject.name).limit(limit).offset(offset)).all()
    result = []
    for actor in rows:
        rels = db.scalars(select(AttackRelationship).where(AttackRelationship.revoked.is_(False),
            or_(AttackRelationship.source_ref == actor.stix_id, AttackRelationship.target_ref == actor.stix_id))).all()
        linked = []
        for rel in rels:
            other_ref = rel.target_ref if rel.source_ref == actor.stix_id else rel.source_ref
            obj = db.scalar(select(AttackObject).where(AttackObject.stix_id == other_ref))
            if obj and obj.object_type in {"malware", "tool", "attack-pattern", "campaign"}:
                linked.append({"type": obj.object_type, "name": obj.name, "external_id": obj.external_id, "url": obj.url, "relationship": rel.relationship_type})
        result.append({"stix_id": actor.stix_id, "id": actor.external_id, "name": actor.name,
            "description": actor.description, "aliases": json.loads(actor.aliases or "[]"), "url": actor.url, "related_intelligence": linked[:40],
            "relationship_count": len(rels)})
    return result


@app.get("/api/attack/campaigns")
def attack_campaigns(q: str | None = Query(None, max_length=160), limit: int = Query(100, ge=1, le=300),
                     offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(AttackObject).where(AttackObject.object_type == "campaign",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))
    if q:
        pattern = f"%{q}%"
        stmt = stmt.where(or_(AttackObject.name.ilike(pattern), AttackObject.description.ilike(pattern)))
    rows = db.scalars(stmt.order_by(AttackObject.modified_at.desc().nullslast(), AttackObject.name).limit(limit).offset(offset)).all()
    result = []
    for campaign in rows:
        rels = db.scalars(select(AttackRelationship).where(AttackRelationship.revoked.is_(False),
            or_(AttackRelationship.source_ref == campaign.stix_id, AttackRelationship.target_ref == campaign.stix_id))).all()
        linked = []
        for rel in rels:
            other_ref = rel.target_ref if rel.source_ref == campaign.stix_id else rel.source_ref
            obj = db.scalar(select(AttackObject).where(AttackObject.stix_id == other_ref))
            if obj and obj.object_type in {"intrusion-set", "malware", "tool", "attack-pattern"}:
                linked.append({"type": obj.object_type, "name": obj.name, "external_id": obj.external_id, "url": obj.url, "relationship": rel.relationship_type})
        result.append({"stix_id": campaign.stix_id, "id": campaign.external_id, "name": campaign.name,
            "description": campaign.description, "aliases": json.loads(campaign.aliases or "[]"), "url": campaign.url, "related_intelligence": linked[:40],
            "relationship_count": len(rels), "modified_at": campaign.modified_at})
    return result


@app.get("/api/attack/actors/summary")
def attack_actor_summary(db: Session = Depends(get_db)):
    actors = db.scalar(select(func.count(AttackObject.id)).where(AttackObject.object_type == "intrusion-set",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))) or 0
    campaigns = db.scalar(select(func.count(AttackObject.id)).where(AttackObject.object_type == "campaign",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))) or 0
    return {"actors": actors, "campaigns": campaigns}


def attack_object_payload(obj):
    return {
        "stix_id": obj.stix_id, "type": obj.object_type, "external_id": obj.external_id,
        "name": obj.name, "description": obj.description, "url": obj.url,
        "tactics": json.loads(obj.kill_chain_phases or "[]"),
        "platforms": json.loads(obj.platforms or "[]"),
        "revoked": obj.revoked, "deprecated": obj.deprecated,
        "modified_at": obj.modified_at, "source_version": obj.source_version,
    }


@app.get("/api/attack/summary")
def attack_summary(db: Session = Depends(get_db)):
    counts = db.query(AttackObject.object_type, func.count(AttackObject.id)).filter(
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False)
    ).group_by(AttackObject.object_type).all()
    return {"objects": {kind: count for kind, count in counts},
            "relationships": db.scalar(select(func.count(AttackRelationship.id)).where(AttackRelationship.revoked.is_(False))) or 0,
            "source": "MITRE ATT&CK Enterprise STIX 2.1"}


@app.get("/api/attack/tactics")
def attack_tactics(q: str | None = Query(None, max_length=160), limit: int = Query(100, ge=1, le=200), db: Session = Depends(get_db)):
    stmt = select(AttackObject).where(AttackObject.object_type == "x-mitre-tactic", AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))
    if q:
        stmt = stmt.where(AttackObject.name.ilike(f"%{q}%"))
    rows = db.scalars(stmt.order_by(AttackObject.name).limit(limit)).all()
    return [attack_object_payload(row) for row in rows]


@app.get("/api/attack/techniques")
def attack_techniques(q: str | None = Query(None, max_length=160), tactic: str | None = None,
                      platform: str | None = None, limit: int = Query(100, ge=1, le=200),
                      offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(AttackObject).where(AttackObject.object_type == "attack-pattern",
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))
    if q:
        stmt = stmt.where(or_(AttackObject.name.ilike(f"%{q}%"), AttackObject.external_id.ilike(f"%{q}%"), AttackObject.description.ilike(f"%{q}%")))
    if tactic:
        stmt = stmt.where(AttackObject.kill_chain_phases.ilike(f"%{tactic}%"))
    if platform:
        stmt = stmt.where(AttackObject.platforms.ilike(f"%{platform}%"))
    rows = db.scalars(stmt.order_by(AttackObject.external_id, AttackObject.name).limit(limit).offset(offset)).all()
    return [attack_object_payload(row) for row in rows]


@app.get("/api/attack/groups")
def attack_groups(q: str | None = Query(None, max_length=160), limit: int = Query(100, ge=1, le=200), db: Session = Depends(get_db)):
    stmt = select(AttackObject).where(AttackObject.object_type == "intrusion-set", AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False))
    if q:
        stmt = stmt.where(or_(AttackObject.name.ilike(f"%{q}%"), AttackObject.external_id.ilike(f"%{q}%")))
    rows = db.scalars(stmt.order_by(AttackObject.name).limit(limit)).all()
    return [attack_object_payload(row) for row in rows]


@app.get("/api/attack/techniques/{external_id}")
def attack_technique_detail(external_id: str, db: Session = Depends(get_db)):
    obj = db.scalar(select(AttackObject).where(AttackObject.object_type == "attack-pattern", AttackObject.external_id == external_id.upper()))
    if not obj:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="ATT&CK technique not found")
    relations = db.scalars(select(AttackRelationship).where(
        or_(AttackRelationship.source_ref == obj.stix_id, AttackRelationship.target_ref == obj.stix_id),
        AttackRelationship.revoked.is_(False)
    ).limit(200)).all()
    related_ids = {r.source_ref for r in relations} | {r.target_ref for r in relations}
    related = db.scalars(select(AttackObject).where(AttackObject.stix_id.in_(related_ids))).all() if related_ids else []
    by_id = {x.stix_id: x for x in related}
    return {**attack_object_payload(obj), "relationships": [
        {"type": r.relationship_type, "description": r.description,
         "source": attack_object_payload(by_id[r.source_ref]) if r.source_ref in by_id else None,
         "target": attack_object_payload(by_id[r.target_ref]) if r.target_ref in by_id else None}
        for r in relations
    ]}


@app.get("/api/iocs/{ioc_id}/sources")
def ioc_source_observations(ioc_id: int, db: Session = Depends(get_db)):
    """Return individual source evidence for one IOC, preserving source-level provenance."""
    item = db.get(IOC, ioc_id)
    if item is None:
        raise HTTPException(status_code=404, detail="IOC not found")
    rows = db.scalars(select(IOCSourceObservation).where(
        IOCSourceObservation.ioc_id == ioc_id
    ).order_by(IOCSourceObservation.source_name.asc())).all()
    return {
        "ioc_id": ioc_id,
        "ioc": item.ioc_value,
        "source_count": len(rows) if rows else (item.source_count or 1),
        "sources": [{
            "source": row.source_name,
            "confidence": row.confidence,
            "first_seen": row.first_seen,
            "last_seen": row.last_seen,
            "reference": row.reference,
            "metadata": json.loads(row.metadata_json or "{}"),
            "observed_at": row.observed_at,
            "provenance_level": "persisted_source_observation",
        } for row in rows],
        "provenance_complete": bool(rows),
        "note": "A source row records that this feed independently reported the indicator; it is not proof of independent underlying collection if feeds share upstream data."
    }


@app.get("/api/iocs/lifecycle/summary")
def ioc_lifecycle_summary(db: Session = Depends(get_db)):
    """Aggregate IOC freshness states; these labels describe observation age only."""
    now = datetime.now(timezone.utc)
    fresh_cutoff = now - timedelta(days=7)
    aging_cutoff = now - timedelta(days=30)
    stale_cutoff = now - timedelta(days=90)
    observed = func.coalesce(IOC.last_seen, IOC.first_seen, IOC.updated_at)
    counts = {
        "fresh": db.scalar(select(func.count(IOC.id)).where(observed >= fresh_cutoff)) or 0,
        "aging": db.scalar(select(func.count(IOC.id)).where(observed < fresh_cutoff, observed >= aging_cutoff)) or 0,
        "stale": db.scalar(select(func.count(IOC.id)).where(observed < aging_cutoff, observed >= stale_cutoff)) or 0,
        "expired": db.scalar(select(func.count(IOC.id)).where(observed < stale_cutoff)) or 0,
        "unknown": db.scalar(select(func.count(IOC.id)).where(observed.is_(None))) or 0,
    }
    return {
        "generated_at": now,
        "total": sum(counts.values()),
        "states": counts,
        "threshold_days": {"fresh": 7, "aging": 30, "stale": 90},
        "method": "last_seen, then first_seen, then updated_at; age-based observation freshness only",
        "warning": "Lifecycle is not a verdict that an IOC is benign, malicious, or currently active.",
    }


@app.get("/api/iocs/lifecycle")
def ioc_lifecycle_list(
    status: str | None = Query(None, pattern="^(fresh|aging|stale|expired|unknown)$"),
    ioc_type: str | None = None,
    q: str | None = Query(None, max_length=300),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Return bounded IOC records with their deterministic freshness assessment."""
    stmt = select(IOC)
    if ioc_type and ioc_type != "all":
        stmt = stmt.where(IOC.ioc_type == ioc_type)
    if q:
        pattern = "%" + q.strip() + "%"
        stmt = stmt.where(or_(IOC.ioc_value.ilike(pattern), IOC.malware.ilike(pattern),
                              IOC.threat_type.ilike(pattern), IOC.tags.ilike(pattern)))
    rows = db.scalars(stmt.order_by(
        func.coalesce(IOC.last_seen, IOC.first_seen, IOC.updated_at).desc().nullslast(),
        IOC.id.desc()).limit(2000)).all()
    results = []
    now = datetime.now(timezone.utc)
    for item in rows:
        lifecycle = classify_ioc_lifecycle(item.first_seen, item.last_seen, item.updated_at, now)
        if status and lifecycle["status"] != status:
            continue
        results.append({
            "id": item.id,
            "ioc": item.ioc_value,
            "type": item.ioc_type,
            "source": item.source_name,
            "threat_type": item.threat_type,
            "malware": item.malware,
            "confidence": item.confidence,
            "reputation_score": item.reputation_score,
            "source_count": item.source_count or 1,
            "lifecycle": lifecycle,
            "reference": item.reference,
        })
    total = len(results)
    return {"items": results[offset:offset + limit], "total": total,
            "scanned": len(rows), "scan_cap": 2000, "scan_cap_reached": len(rows) == 2000,
            "limit": limit, "offset": offset,
            "note": "The endpoint assesses observation freshness, not current maliciousness."}
