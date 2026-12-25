from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import re
from fastapi import FastAPI, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session
from .db import Base, engine, SessionLocal
from .models import Event

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    # Safe additive migration for existing PostgreSQL deployments.
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE events ADD COLUMN IF NOT EXISTS cvss_score DOUBLE PRECISION")
        conn.exec_driver_sql("ALTER TABLE events ADD COLUMN IF NOT EXISTS cvss_severity VARCHAR(24)")
        conn.exec_driver_sql("ALTER TABLE events ADD COLUMN IF NOT EXISTS epss_score DOUBLE PRECISION")
        conn.exec_driver_sql("ALTER TABLE events ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION")
        conn.exec_driver_sql("ALTER TABLE events ADD COLUMN IF NOT EXISTS enrichment_checked_at TIMESTAMP WITH TIME ZONE")
    yield

app = FastAPI(title="CyberPulse API", version="0.3.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_headers=["*"])

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "cyberpulse-api", "timestamp": datetime.now(timezone.utc)}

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

@app.get("/api/events")
def events(
    category: str | None = None,
    source: str | None = None,
    severity: str | None = None,
    q: str | None = Query(None, max_length=200),
    from_date: date | None = None,
    to_date: date | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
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
        correlations[cve.upper()] = db.scalar(
            select(func.count(Event.id)).where(or_(Event.title.ilike(pattern), Event.summary.ilike(pattern)))
        ) or 1

    return [{
        "id": e.id,
        "source": e.source_name,
        "category": e.category,
        "title": e.title,
        "summary": e.summary,
        "url": e.url,
        "severity": "unknown" if e.source_name == "CISA KEV" and not e.cvss_severity else (e.cvss_severity or e.severity),
        "exploitation_status": "known_exploited" if "CISA KEV" in e.source_name else "unknown",
        "confidence": e.confidence,
        "published_at": e.published_at,
        "collected_at": e.collected_at,
        "external_id": e.external_id,
        "cvss_score": e.cvss_score,
        "cvss_severity": e.cvss_severity,
        "epss_score": e.epss_score,
        "epss_percentile": e.epss_percentile,
        "correlation_count": max([correlations.get(c.upper(), 1) for c in CVE_RE.findall(f"{e.title} {e.summary}")], default=1),
    } for e in rows]
