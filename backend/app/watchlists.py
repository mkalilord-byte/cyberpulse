"""Public read-only threat watchlists with token-protected administration."""
import hmac
import json
import os
import re
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Watchlist, WatchlistAlert, WatchlistItem

router = APIRouter(prefix="/api/watchlists", tags=["Threat watchlists"])
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class WatchlistCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = Field(default="", max_length=2000)


class WatchlistUpdate(BaseModel):
    enabled: bool


class WatchlistItemCreate(BaseModel):
    target_type: Literal["ioc", "cve", "actor", "campaign", "country", "sector"]
    target_value: str = Field(min_length=2, max_length=500)
    label: str | None = Field(default=None, max_length=240)


def require_write_token(x_watchlists_token: str | None = Header(default=None, alias="X-Watchlists-Token")):
    expected = os.getenv("WATCHLISTS_WRITE_TOKEN", "").strip()
    if not expected:
        raise HTTPException(status_code=503, detail="Watchlist administration is disabled; configure WATCHLISTS_WRITE_TOKEN")
    if not x_watchlists_token or not hmac.compare_digest(x_watchlists_token.encode('utf-8'), expected.encode('utf-8')):
        raise HTTPException(status_code=403, detail="A valid watchlist administration token is required")


def normalize_target(target_type: str, value: str) -> str:
    normalized = value.strip()
    if target_type == "cve":
        normalized = normalized.upper()
        if not CVE_PATTERN.fullmatch(normalized):
            raise HTTPException(status_code=422, detail="CVE targets must use CVE-YYYY-NNNN format")
    elif target_type in {"actor", "campaign", "country", "sector"}:
        if len(normalized) < 2:
            raise HTTPException(status_code=422, detail="Target must contain at least two characters")
    elif target_type == "ioc":
        if not normalized or any(ord(char) < 32 for char in normalized):
            raise HTTPException(status_code=422, detail="Invalid IOC target")
        if normalized.startswith(("http://", "https://")):
            pass
        else:
            normalized = normalized.lower()
    return normalized


def item_payload(item: WatchlistItem):
    return {"id": item.id, "target_type": item.target_type, "target_value": item.target_value,
            "label": item.label, "enabled": item.enabled, "created_at": item.created_at}


def watchlist_payload(db: Session, row: Watchlist):
    items = db.scalars(select(WatchlistItem).where(WatchlistItem.watchlist_id == row.id).order_by(WatchlistItem.id)).all()
    alert_count = db.scalar(select(func.count(WatchlistAlert.id)).where(WatchlistAlert.watchlist_id == row.id)) or 0
    open_count = db.scalar(select(func.count(WatchlistAlert.id)).where(
        WatchlistAlert.watchlist_id == row.id, WatchlistAlert.status == "new")) or 0
    return {"id": row.id, "name": row.name, "description": row.description, "enabled": row.enabled,
            "created_at": row.created_at, "updated_at": row.updated_at,
            "item_count": len(items), "alert_count": alert_count, "open_alert_count": open_count,
            "items": [item_payload(item) for item in items]}


def alert_payload(db: Session, row: WatchlistAlert):
    deliveries = db.execute(text("""
        SELECT channel, status, attempts, delivered_at, last_error
        FROM alert_channel_deliveries WHERE event_id = :event_id ORDER BY id
    """), {"event_id": row.alert_event_id}).mappings().all() if row.alert_event_id else []
    return {"id": row.id, "watchlist_id": row.watchlist_id, "item_id": row.item_id,
            "match_type": row.match_type, "matched_entity_id": row.matched_entity_id,
            "severity": row.severity, "title": row.title, "message": row.message,
            "evidence": _json_list(row.evidence), "status": row.status,
            "detected_at": row.detected_at, "acknowledged_at": row.acknowledged_at,
            "deliveries": [{"channel": d["channel"], "status": d["status"], "attempts": d["attempts"],
                            "delivered_at": d["delivered_at"], "last_error": d["last_error"]} for d in deliveries],
            "alert_event_id": row.alert_event_id}


def _json_list(value):
    try:
        result = json.loads(value or "[]")
        return result if isinstance(result, list) else []
    except (TypeError, ValueError):
        return []


@router.get("")
def list_watchlists(db: Session = Depends(get_db)):
    rows = db.scalars(select(Watchlist).order_by(Watchlist.updated_at.desc(), Watchlist.id.desc())).all()
    return {"items": [watchlist_payload(db, row) for row in rows], "count": len(rows),
            "administration_enabled": bool(os.getenv("WATCHLISTS_WRITE_TOKEN", "").strip())}


@router.get("/alerts")
def list_watchlist_alerts(
    status: str | None = Query(None, pattern="^(new|acknowledged|all)$"),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = select(WatchlistAlert).order_by(WatchlistAlert.detected_at.desc(), WatchlistAlert.id.desc())
    if status and status != "all":
        query = query.where(WatchlistAlert.status == status)
    rows = db.scalars(query.limit(limit)).all()
    return {"items": [alert_payload(db, row) for row in rows], "count": len(rows)}


@router.get("/{watchlist_id}")
def get_watchlist(watchlist_id: int, db: Session = Depends(get_db)):
    row = db.get(Watchlist, watchlist_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Watchlist not found")
    return watchlist_payload(db, row)


@router.post("", status_code=201, dependencies=[Depends(require_write_token)])
def create_watchlist(payload: WatchlistCreate, db: Session = Depends(get_db)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Watchlist name cannot be blank")
    now = datetime.now(timezone.utc)
    row = Watchlist(name=name, description=payload.description.strip(), enabled=True,
                    created_at=now, updated_at=now)
    db.add(row)
    db.commit()
    db.refresh(row)
    return watchlist_payload(db, row)


@router.patch("/{watchlist_id}", dependencies=[Depends(require_write_token)])
def update_watchlist(watchlist_id: int, payload: WatchlistUpdate, db: Session = Depends(get_db)):
    row = db.get(Watchlist, watchlist_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Watchlist not found")
    row.enabled = payload.enabled
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    return watchlist_payload(db, row)


@router.post("/{watchlist_id}/items", status_code=201, dependencies=[Depends(require_write_token)])
def add_watchlist_item(watchlist_id: int, payload: WatchlistItemCreate, db: Session = Depends(get_db)):
    watchlist = db.get(Watchlist, watchlist_id)
    if watchlist is None:
        raise HTTPException(status_code=404, detail="Watchlist not found")
    value = normalize_target(payload.target_type, payload.target_value)
    existing = db.scalar(select(WatchlistItem).where(
        WatchlistItem.watchlist_id == watchlist_id,
        WatchlistItem.target_type == payload.target_type,
        func.lower(WatchlistItem.target_value) == value.lower()))
    if existing:
        raise HTTPException(status_code=409, detail="This target is already in the watchlist")
    row = WatchlistItem(watchlist_id=watchlist_id, target_type=payload.target_type,
                        target_value=value, label=(payload.label or "").strip() or None,
                        enabled=True, created_at=datetime.now(timezone.utc))
    db.add(row)
    watchlist.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return item_payload(row)


@router.delete("/{watchlist_id}/items/{item_id}", status_code=200, dependencies=[Depends(require_write_token)])
def delete_watchlist_item(watchlist_id: int, item_id: int, db: Session = Depends(get_db)):
    row = db.scalar(select(WatchlistItem).where(
        WatchlistItem.id == item_id, WatchlistItem.watchlist_id == watchlist_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Watchlist item not found")
    db.delete(row)
    watchlist = db.get(Watchlist, watchlist_id)
    if watchlist:
        watchlist.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"deleted": True}


@router.post("/alerts/{alert_id}/acknowledge", dependencies=[Depends(require_write_token)])
def acknowledge_watchlist_alert(alert_id: int, db: Session = Depends(get_db)):
    row = db.get(WatchlistAlert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Watchlist alert not found")
    row.status = "acknowledged"
    row.acknowledged_at = datetime.now(timezone.utc)
    db.commit()
    return alert_payload(db, row)
