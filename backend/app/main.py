from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from fastapi import FastAPI, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from .db import Base, engine, SessionLocal
from .models import Event

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield

app = FastAPI(title="CyberPulse API", version="0.2.0", lifespan=lifespan)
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
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    day_end = (now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)).astimezone(timezone.utc)
    total = db.scalar(select(func.count(Event.id))) or 0
    published_today = db.scalar(
        select(func.count(Event.id)).where(
            Event.published_at >= day_start,
            Event.published_at < day_end,
        )
    ) or 0
    kev = db.scalar(
        select(func.count(Event.id)).where(Event.source_name == "CISA KEV")
    ) or 0
    sources = db.scalar(select(func.count(func.distinct(Event.source_name)))) or 0
    return {
        "total_events": total,
        "published_today": published_today,
        "kev_entries": kev,
        "connected_sources": sources,
    }

@app.get("/api/events")
def events(category: str | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(Event)
    if category:
        stmt = stmt.where(Event.category == category)
    stmt = stmt.order_by(Event.published_at.desc().nullslast(), Event.collected_at.desc()).limit(limit).offset(offset)
    rows = db.scalars(stmt).all()
    return [
        {
            "id": e.id,
            "source": e.source_name,
            "category": e.category,
            "title": e.title,
            "summary": e.summary,
            "url": e.url,
            # CISA KEV confirms known exploitation, not CVSS severity.
            "severity": "unknown" if e.source_name == "CISA KEV" else e.severity,
            "exploitation_status": "known_exploited" if e.source_name == "CISA KEV" else "unknown",
            "confidence": e.confidence,
            "published_at": e.published_at,
            "collected_at": e.collected_at,
            "external_id": e.external_id,
        }
        for e in rows
    ]
