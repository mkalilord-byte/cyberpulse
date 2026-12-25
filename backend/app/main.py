from contextlib import asynccontextmanager
from datetime import datetime, timezone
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

app = FastAPI(title="CyberPulse API", version="0.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_headers=["*"])

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "cyberpulse-api", "timestamp": datetime.now(timezone.utc)}

@app.get("/api/summary")
def summary(db: Session = Depends(get_db)):
    total = db.scalar(select(func.count(Event.id))) or 0
    recent = db.scalar(select(func.count(Event.id)).where(Event.collected_at >= datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0))) or 0
    kev = db.scalar(select(func.count(Event.id)).where(Event.category == "vulnerability")) or 0
    return {"total_events": total, "collected_today": recent, "kev_entries": kev}

@app.get("/api/events")
def events(category: str | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    stmt = select(Event)
    if category: stmt = stmt.where(Event.category == category)
    stmt = stmt.order_by(Event.published_at.desc().nullslast(), Event.collected_at.desc()).limit(limit).offset(offset)
    rows = db.scalars(stmt).all()
    return [{"id":e.id,"source":e.source_name,"category":e.category,"title":e.title,"summary":e.summary,"url":e.url,"severity":e.severity,"confidence":e.confidence,"published_at":e.published_at,"collected_at":e.collected_at,"external_id":e.external_id} for e in rows]
