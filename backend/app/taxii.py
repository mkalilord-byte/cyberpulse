"""Read-only TAXII 2.1 server exposing CyberPulse's public STIX intelligence.

The collection is intentionally public and read-only. It exposes supported IOC
indicators and MITRE ATT&CK objects/relationships; it does not turn raw events
or text mentions into incident or attribution claims.
"""
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from .db import SessionLocal
from .intelligence import export_stix_bundle

router = APIRouter(prefix="/taxii2", tags=["TAXII 2.1"])
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
COLLECTION_ID = "cyberpulse-public-cti"
COLLECTION_TITLE = "CyberPulse Public CTI"
MAX_OBJECTS = 5000


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def taxii_response(payload, status_code=200):
    return Response(
        content=json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str),
        status_code=status_code,
        media_type=TAXII_MEDIA_TYPE,
        headers={"X-TAXII-Content-Type": TAXII_MEDIA_TYPE},
    )


def parse_taxii_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid TAXII timestamp; use ISO 8601 UTC")


def filter_stix_objects(objects, match_types=None, match_ids=None, added_after=None, match_versions=None):
    """Apply TAXII object/manifest filters without mutating source objects."""
    types = {x.strip() for x in (match_types or "").split(",") if x.strip()}
    ids = {x.strip() for x in (match_ids or "").split(",") if x.strip()}
    versions = {x.strip() for x in (match_versions or "").split(",") if x.strip()}
    cutoff = parse_taxii_timestamp(added_after) if added_after else None
    result = []
    for item in objects:
        if types and item.get("type") not in types:
            continue
        if ids and item.get("id") not in ids:
            continue
        version = item.get("modified") or item.get("created")
        if versions and version not in versions:
            continue
        if cutoff:
            stamp = parse_taxii_timestamp(item.get("modified") or item.get("created") or item.get("date_added"))
            if stamp is None or stamp <= cutoff:
                continue
        result.append(item)
    return result


def paginate(items, limit, next_token):
    try:
        offset = int(next_token or "0")
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid TAXII next token")
    if offset < 0 or offset > len(items):
        raise HTTPException(status_code=400, detail="TAXII next token is out of range")
    page = items[offset:offset + limit]
    end = offset + len(page)
    more = end < len(items)
    return page, more, str(end) if more else None


def collection_document():
    return {
        "id": COLLECTION_ID,
        "title": COLLECTION_TITLE,
        "description": "Public read-only CyberPulse intelligence: supported STIX 2.1 indicators and MITRE ATT&CK objects and relationships.",
        "can_read": True,
        "can_write": False,
        "media_types": [STIX_MEDIA_TYPE],
    }


def stix_objects(db):
    bundle = export_stix_bundle(limit=MAX_OBJECTS, db=db)
    return sorted(bundle.get("objects", []), key=lambda item: (item.get("id") or ""))


@router.get("/", include_in_schema=False)
def taxii_discovery(request: Request):
    api_root = str(request.base_url).rstrip("/") + "/taxii2/api/"
    return taxii_response({
        "title": "CyberPulse TAXII 2.1 Server",
        "description": "Public read-only TAXII 2.1 interface for CyberPulse STIX intelligence.",
        "contact": "CyberPulse project maintainers",
        "default": api_root,
        "api_roots": [api_root],
    })


@router.get("/api/", include_in_schema=False)
def taxii_api_root():
    return taxii_response({
        "title": "CyberPulse Public CTI API Root",
        "versions": ["2.1"],
        "max_content_length": 10485760,
    })


@router.get("/api/collections/", include_in_schema=False)
def taxii_collections():
    return taxii_response({"collections": [collection_document()]})


@router.get("/api/collections/{collection_id}/", include_in_schema=False)
def taxii_collection(collection_id: str):
    if collection_id != COLLECTION_ID:
        raise HTTPException(status_code=404, detail="TAXII collection not found")
    return taxii_response(collection_document())


@router.get("/api/collections/{collection_id}/objects/", include_in_schema=False)
def taxii_objects(
    collection_id: str,
    match_type: str | None = Query(None, alias="match[type]"),
    match_id: str | None = Query(None, alias="match[id]"),
    added_after: str | None = Query(None, alias="added_after"),
    match_version: str | None = Query(None, alias="match[version]"),
    limit: int = Query(100, ge=1, le=MAX_OBJECTS),
    next_token: str | None = Query(None, alias="next"),
    db: Session = Depends(get_db),
):
    if collection_id != COLLECTION_ID:
        raise HTTPException(status_code=404, detail="TAXII collection not found")
    objects = filter_stix_objects(stix_objects(db), match_type, match_id, added_after, match_version)
    page, more, next_value = paginate(objects, limit, next_token)
    return taxii_response({"objects": page, "more": more, "next": next_value})


@router.get("/api/collections/{collection_id}/manifest/", include_in_schema=False)
def taxii_manifest(
    collection_id: str,
    match_type: str | None = Query(None, alias="match[type]"),
    match_id: str | None = Query(None, alias="match[id]"),
    added_after: str | None = Query(None, alias="added_after"),
    match_version: str | None = Query(None, alias="match[version]"),
    limit: int = Query(100, ge=1, le=MAX_OBJECTS),
    next_token: str | None = Query(None, alias="next"),
    db: Session = Depends(get_db),
):
    if collection_id != COLLECTION_ID:
        raise HTTPException(status_code=404, detail="TAXII collection not found")
    objects = filter_stix_objects(stix_objects(db), match_type, match_id, added_after, match_version)
    manifest = [
        {"id": item["id"], "date_added": item.get("modified") or item.get("created"),
         "version": item.get("modified") or item.get("created")}
        for item in objects if item.get("id")
    ]
    page, more, next_value = paginate(manifest, limit, next_token)
    return taxii_response({"objects": page, "more": more, "next": next_value})



@router.get("/api/collections/{collection_id}/objects/{object_id}/", include_in_schema=False)
def taxii_object(
    collection_id: str,
    object_id: str,
    match_version: str | None = Query(None, alias="match[version]"),
    db: Session = Depends(get_db),
):
    if collection_id != COLLECTION_ID:
        raise HTTPException(status_code=404, detail="TAXII collection not found")
    objects = filter_stix_objects(stix_objects(db), match_ids=object_id, match_versions=match_version)
    if not objects:
        raise HTTPException(status_code=404, detail="STIX object not found in TAXII collection")
    return taxii_response({"objects": objects})


@router.get("/api/status/{status_id}/", include_in_schema=False)
def taxii_status(status_id: str):
    # This read-only service does not accept asynchronous write requests.
    raise HTTPException(status_code=404, detail="TAXII status not found")
