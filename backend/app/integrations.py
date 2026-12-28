"""Read-only SIEM/SOAR integration feeds and interoperable event serialization."""
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from .db import SessionLocal
from .models import Event, IOC

router = APIRouter(prefix="/api/integrations", tags=["External integrations"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _iso(value):
    return value.isoformat() if isinstance(value, datetime) else None


def _epoch_ms(value):
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return int(value.timestamp() * 1000)


def _leef_time(value):
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _json_list(value):
    try:
        parsed = json.loads(value or "[]")
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _cef_escape(value):
    return ("" if value is None else str(value)).replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_severity(value):
    return {"critical": 10, "high": 8, "medium": 5, "moderate": 5, "low": 3, "informational": 1, "info": 1}.get((value or "").lower(), 0)


def event_to_cef(event):
    header = "|".join(["CEF:0", "CyberPulse", "CTI", "1.0", _cef_escape(str(event.category or 'unknown') + '.' + str(event.cvss_severity or event.severity or 'unknown')), _cef_escape(event.title), str(_cef_severity(event.cvss_severity or event.severity))])
    extension = {
        "cat": event.category, "rt": _epoch_ms(event.collected_at),
        "msg": event.summary, "externalId": event.external_id,
        "cs1": event.confidence, "cs1Label": "CyberPulse confidence",
        "cn1": event.cvss_score, "cn1Label": "CVSS",
        "cn2": event.epss_score, "cn2Label": "EPSS",
        "cs2": event.source_name, "cs2Label": "Source feed",
        "cs3": _iso(event.published_at), "cs3Label": "Published at",
        "cs4": event.url, "cs4Label": "Reference URL",
        "cs5": event.id, "cs5Label": "CyberPulse event ID",
    }
    return header + "|" + " ".join(f"{key}={_cef_escape(value)}" for key, value in extension.items() if value is not None and value != "")


def event_to_leef(event):
    header = "|".join(["LEEF:2.0", "CyberPulse", "CTI", "1.0", str(event.category or "unknown"), "x09"])
    fields = {
        "eventId": event.id, "title": event.title,
        "severity": event.cvss_severity or event.severity,
        "sev": _cef_severity(event.cvss_severity or event.severity),
        "cat": event.category, "source": event.source_name,
        "confidence": event.confidence, "devTimeFormat": "yyyy-MM-dd'T'HH:mm:ss.SSSZ", "devTime": _leef_time(event.published_at or event.collected_at),
        "url": event.url, "externalId": event.external_id,
        "cvss": event.cvss_score, "epss": event.epss_score,
        "summary": event.summary,
    }
    body = "\t".join(
        f"{key}={str(value).replace(chr(9), ' ').replace(chr(10), ' ').replace(chr(13), ' ')}"
        for key, value in fields.items() if value is not None and value != ""
    )
    return header + "|" + body


def event_to_json(event):
    return {
        "id": event.id, "source": event.source_name, "category": event.category,
        "title": event.title, "summary": event.summary, "url": event.url,
        "severity": event.cvss_severity or event.severity, "source_severity": event.severity, "cvss_severity": event.cvss_severity, "confidence": event.confidence,
        "published_at": _iso(event.published_at), "collected_at": _iso(event.collected_at),
        "external_id": event.external_id, "cvss_score": event.cvss_score,
        "epss_score": event.epss_score,
    }


@router.get("/health")
def integration_health():
    """Advertise supported pull interfaces without exposing configured secrets."""
    return {
        "status": "ok",
        "interfaces": {
            "siem_events": {"enabled": True, "formats": ["json", "cef", "leef"], "method": "GET"},
            "siem_iocs": {"enabled": True, "formats": ["json"], "method": "GET"},
            "soar": {"mode": "read_only_polling", "actions_executed": False},
            "webhooks": {"delivery": "collector_configured", "secret_exposed": False},
        },
        "authentication": "none_public_read_only",
    }


@router.get("/siem/events")
def siem_events(
    format: str = Query("json", pattern="^(json|cef|leef)$"),
    limit: int = Query(100, ge=1, le=1000),
    after_id: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(Event).where(Event.id > after_id).order_by(Event.id.asc()).limit(limit + 1)).all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    if format == "cef":
        return PlainTextResponse("\n".join(event_to_cef(row) for row in rows), media_type="application/cef")
    if format == "leef":
        return PlainTextResponse("\n".join(event_to_leef(row) for row in rows), media_type="text/plain")
    return {
        "items": [event_to_json(row) for row in rows],
        "count": len(rows), "has_more": has_more,
        "next_after_id": rows[-1].id if rows else after_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/siem/iocs")
def siem_iocs(
    limit: int = Query(100, ge=1, le=1000),
    after_id: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(IOC).where(IOC.id > after_id).order_by(IOC.id.asc()).limit(limit + 1)).all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    items = [{
        "id": row.id, "value": row.ioc_value, "type": row.ioc_type,
        "source": row.source_name, "threat_type": row.threat_type,
        "malware": row.malware, "confidence": row.confidence,
        "reputation_score": row.reputation_score, "first_seen": _iso(row.first_seen),
        "last_seen": _iso(row.last_seen), "reference": row.reference,
        "tags": _json_list(row.tags),
        "updated_at": _iso(row.updated_at),
    } for row in rows]
    return {"items": items, "count": len(items), "has_more": has_more,
            "next_after_id": rows[-1].id if rows else after_id,
            "generated_at": datetime.now(timezone.utc).isoformat()}


@router.get("/soar/alerts")
def soar_alert_feed(
    limit: int = Query(100, ge=1, le=500),
    after_id: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Polling-friendly alert feed; execution and acknowledgement remain external."""
    rows = db.scalars(select(Event).where(Event.id > after_id, func.lower(func.coalesce(Event.cvss_severity, Event.severity)).in_(["critical", "high"])).order_by(Event.id.asc()).limit(limit + 1)).all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return {"items": [event_to_json(row) for row in rows], "count": len(rows),
            "has_more": has_more, "next_after_id": rows[-1].id if rows else after_id,
            "execution_supported": False}


@router.get("/webhook-contract")
def webhook_contract():
    return {
        "delivery": "outbound_from_collector",
        "configuration": ["ALERT_WEBHOOK_URLS", "ALERT_WEBHOOK_SECRET", "ALERT_WEBHOOK_ALLOW_HTTP"],
        "authentication": "Authorization: Bearer <ALERT_WEBHOOK_SECRET> when a secret is configured",
        "security": "Use HTTPS endpoints. HTTP requires an explicit opt-in and should be limited to isolated test networks.",
        "payload": {"event_id": 123, "title": "Example alert", "severity": "high", "source": "CyberPulse"},
        "note": "This contract describes collector delivery; this API does not expose or return webhook secrets.",
    }
