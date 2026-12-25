from datetime import datetime, timezone
from sqlalchemy import String, Text, DateTime, Integer, Float, Index
from sqlalchemy.orm import Mapped, mapped_column
from .db import Base


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_key: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    source_name: Mapped[str] = mapped_column(String(160), index=True)
    category: Mapped[str] = mapped_column(String(48), index=True)
    title: Mapped[str] = mapped_column(String(500))
    summary: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(2048))
    severity: Mapped[str] = mapped_column(String(24), default="unknown", index=True)
    confidence: Mapped[str] = mapped_column(String(24), default="unassessed")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    external_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[str | None] = mapped_column(String(24), nullable=True, index=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    enrichment_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CollectorRun(Base):
    __tablename__ = "collector_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_name: Mapped[str] = mapped_column(String(160), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    items_before: Mapped[int] = mapped_column(Integer, default=0)
    items_after: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


Index("ix_events_category_published", Event.category, Event.published_at)
Index("ix_collector_runs_source_started", CollectorRun.source_name, CollectorRun.started_at)


class AttackObject(Base):
    __tablename__ = "attack_objects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    stix_id: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    object_type: Mapped[str] = mapped_column(String(48), index=True)
    external_id: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(500), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    kill_chain_phases: Mapped[str] = mapped_column(Text, default="[]")
    platforms: Mapped[str] = mapped_column(Text, default="[]")
    revoked: Mapped[bool] = mapped_column(default=False)
    deprecated: Mapped[bool] = mapped_column(default=False)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source_version: Mapped[str] = mapped_column(String(32), default="enterprise-attack")


class AttackRelationship(Base):
    __tablename__ = "attack_relationships"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    stix_id: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    source_ref: Mapped[str] = mapped_column(String(160), index=True)
    target_ref: Mapped[str] = mapped_column(String(160), index=True)
    relationship_type: Mapped[str] = mapped_column(String(80), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    revoked: Mapped[bool] = mapped_column(default=False)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


Index("ix_attack_objects_type_external", AttackObject.object_type, AttackObject.external_id)
Index("ix_attack_relationship_refs", AttackRelationship.source_ref, AttackRelationship.target_ref)
