"""Token-protected administration for external scope and entity catalogs."""
import hmac
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from .db import SessionLocal

router = APIRouter(prefix="/api/managed-intel", tags=["Managed intelligence"])


def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def require_token(x_management_token: str | None = Header(default=None, alias="X-Management-Token")):
    expected = os.getenv("INTEL_MANAGEMENT_WRITE_TOKEN", "").strip()
    if not expected:
        raise HTTPException(status_code=503, detail="Management is disabled; configure INTEL_MANAGEMENT_WRITE_TOKEN")
    if not x_management_token or not hmac.compare_digest(x_management_token.encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="A valid intelligence management token is required")


class ScopeCreate(BaseModel):
    organization: str = Field(min_length=2, max_length=160)
    target_type: str = Field(pattern="^(domain|ip|url)$")
    target_value: str = Field(min_length=3, max_length=2048)
    description: str = Field(default="", max_length=500)


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    aliases: list[str] = Field(default_factory=list, max_length=30)
    sector: str = Field(default="Unclassified", max_length=120)
    hq_country: str | None = Field(default=None, max_length=120)
    domains: list[str] = Field(default_factory=list, max_length=50)
    description: str = Field(default="", max_length=2000)


class CountryCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    iso_code: str = Field(min_length=2, max_length=2)
    aliases: list[str] = Field(default_factory=list, max_length=30)


def _json(value):
    return json.dumps(value, ensure_ascii=False)


def _scope_target(payload: ScopeCreate):
    value = payload.target_value.strip()
    kind = payload.target_type
    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise HTTPException(status_code=422, detail="URL must be an http(s) URL without credentials")
        value = parsed.hostname
        kind = "ip" if _is_ip(value) else "domain"
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid IP address")
        if not address.is_global:
            raise HTTPException(status_code=422, detail="Only globally routable public IP addresses are allowed")
        value = address.compressed
    else:
        value = value.lower().rstrip(".")
        if value.startswith("*."):
            value = value[2:]
        labels = value.split(".")
        valid_labels = all(
            1 <= len(label) <= 63
            and label[0].isalnum()
            and label[-1].isalnum()
            and all(char.isascii() and (char.isalnum() or char == "-") for char in label)
            for label in labels
        )
        if len(value) > 253 or len(labels) < 2 or not valid_labels or not labels[-1].isalpha() or not 2 <= len(labels[-1]) <= 63:
            raise HTTPException(status_code=422, detail="Enter a valid public DNS domain")
    return kind, value


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@router.get("/scope")
def list_scope(db: Session = Depends(db_session)):
    rows = db.execute(text("SELECT id, organization, target_type, target_value, description, enabled, created_at, updated_at FROM external_surface_scope_targets ORDER BY organization, target_value")).mappings().all()
    return {"items": [dict(row) for row in rows], "count": len(rows),
            "management_enabled": bool(os.getenv("INTEL_MANAGEMENT_WRITE_TOKEN", "").strip())}


@router.post("/scope", status_code=201, dependencies=[Depends(require_token)])
def add_scope(payload: ScopeCreate, db: Session = Depends(db_session)):
    kind, value = _scope_target(payload)
    org = payload.organization.strip()
    try:
        row = db.execute(text("""
            INSERT INTO external_surface_scope_targets (organization,target_type,target_value,description)
            VALUES (:org,:kind,:value,:description)
            RETURNING id, organization, target_type, target_value, description, enabled, created_at, updated_at
        """), {"org": org, "kind": kind, "value": value, "description": payload.description.strip()}).mappings().one()
        db.commit()
    except Exception as exc:
        db.rollback()
        if "unique" in str(exc).lower():
            raise HTTPException(status_code=409, detail="This target is already configured for the organization")
        raise
    return dict(row)


@router.patch("/scope/{target_id}", dependencies=[Depends(require_token)])
def toggle_scope(target_id: int, enabled: bool, db: Session = Depends(db_session)):
    row = db.execute(text("""
        UPDATE external_surface_scope_targets SET enabled=:enabled, updated_at=now()
        WHERE id=:id RETURNING id, organization, target_type, target_value, description, enabled, created_at, updated_at
    """), {"id": target_id, "enabled": enabled}).mappings().first()
    if not row:
        raise HTTPException(status_code=404, detail="Scope target not found")
    db.commit()
    return dict(row)


@router.delete("/scope/{target_id}", dependencies=[Depends(require_token)])
def delete_scope(target_id: int, db: Session = Depends(db_session)):
    result = db.execute(text("DELETE FROM external_surface_scope_targets WHERE id=:id"), {"id": target_id})
    if not result.rowcount:
        raise HTTPException(status_code=404, detail="Scope target not found")
    db.commit()
    return {"deleted": True}


@router.post("/organizations", status_code=201, dependencies=[Depends(require_token)])
def add_organization(payload: OrganizationCreate, db: Session = Depends(db_session)):
    name = payload.name.strip()
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    aliases = list(dict.fromkeys([name] + [x.strip() for x in payload.aliases if x.strip()]))
    domains = list(dict.fromkeys([x.strip().lower().rstrip(".") for x in payload.domains if x.strip()]))
    row = db.execute(text("""
        INSERT INTO org_intel_custom_organizations (name,slug,aliases_json,sector,hq_country,domains_json,description)
        VALUES (:name,:slug,:aliases,:sector,:country,:domains,:description)
        RETURNING id,name,slug,aliases_json,sector,hq_country,domains_json,description,enabled
    """), {"name": name, "slug": slug, "aliases": _json(aliases), "sector": payload.sector.strip(),
           "country": (payload.hq_country or "").strip() or None, "domains": _json(domains),
           "description": payload.description.strip()}).mappings().first()
    if not row:
        raise HTTPException(status_code=409, detail="Organization already exists")
    db.commit()
    return {**dict(row), "aliases": json.loads(row["aliases_json"]), "domains": json.loads(row["domains_json"])}


@router.post("/countries", status_code=201, dependencies=[Depends(require_token)])
def add_country(payload: CountryCreate, db: Session = Depends(db_session)):
    code = payload.iso_code.strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        raise HTTPException(status_code=422, detail="ISO code must contain two letters")
    aliases = list(dict.fromkeys([payload.name.strip()] + [x.strip() for x in payload.aliases if x.strip()]))
    row = db.execute(text("""
        INSERT INTO org_intel_custom_countries (name,iso_code,aliases_json)
        VALUES (:name,:code,:aliases)
        RETURNING id,name,iso_code,aliases_json,enabled
    """), {"name": payload.name.strip(), "code": code, "aliases": _json(aliases)}).mappings().first()
    if not row:
        raise HTTPException(status_code=409, detail="Country already exists")
    db.commit()
    return {**dict(row), "aliases": json.loads(row["aliases_json"])}
