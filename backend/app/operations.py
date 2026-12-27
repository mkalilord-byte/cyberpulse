"""Production liveness, readiness and low-cardinality Prometheus metrics."""
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from .db import SessionLocal
from .models import CollectorRun, Event, IOC

router = APIRouter(prefix="/api/health", tags=["Operations"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def metrics_payload(events: int, iocs: int, collector_runs: int) -> str:
    values = {
        "cyberpulse_events_total": max(0, int(events)),
        "cyberpulse_iocs_total": max(0, int(iocs)),
        "cyberpulse_collector_runs_total": max(0, int(collector_runs)),
    }
    lines = [
        "# HELP cyberpulse_events_total Number of ingested public CTI events.",
        "# TYPE cyberpulse_events_total gauge",
        f"cyberpulse_events_total {values['cyberpulse_events_total']}",
        "# HELP cyberpulse_iocs_total Number of stored indicators of compromise.",
        "# TYPE cyberpulse_iocs_total gauge",
        f"cyberpulse_iocs_total {values['cyberpulse_iocs_total']}",
        "# HELP cyberpulse_collector_runs_total Number of recorded collector runs.",
        "# TYPE cyberpulse_collector_runs_total gauge",
        f"cyberpulse_collector_runs_total {values['cyberpulse_collector_runs_total']}",
    ]
    return "\n".join(lines) + "\n"


@router.get("/live")
def liveness():
    """Process-level probe; intentionally does not depend on the database."""
    return {"status": "alive", "service": "cyberpulse-api", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/ready")
def readiness(db: Session = Depends(get_db)):
    """Readiness probe requires a reachable database and a completed Alembic migration."""
    try:
        db.execute(text("SELECT 1"))
        version = db.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
        if not version:
            raise HTTPException(status_code=503, detail="Database schema is not migrated")
        return {"status": "ready", "database": "connected", "migration": "applied"}
    except HTTPException:
        raise
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Database or schema is not ready")


@router.get("/diagnostics")
def diagnostics(db: Session = Depends(get_db)):
    """Safe operational inventory; excludes credentials and environment values."""
    try:
        events = db.scalar(select(func.count(Event.id))) or 0
        iocs = db.scalar(select(func.count(IOC.id))) or 0
        runs = db.scalar(select(func.count(CollectorRun.id))) or 0
        latest = db.scalar(select(func.max(CollectorRun.finished_at)))
        return {
            "status": "ok", "inventory": {"events": events, "iocs": iocs, "collector_runs": runs},
            "latest_collector_finished_at": latest.isoformat() if latest else None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Operational diagnostics unavailable")


@router.get("/metrics", include_in_schema=False)
def prometheus_metrics(db: Session = Depends(get_db)):
    try:
        events = db.scalar(select(func.count(Event.id))) or 0
        iocs = db.scalar(select(func.count(IOC.id))) or 0
        runs = db.scalar(select(func.count(CollectorRun.id))) or 0
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Metrics unavailable while database is not ready")
    return Response(content=metrics_payload(events, iocs, runs), media_type="text/plain; version=0.0.4; charset=utf-8")
