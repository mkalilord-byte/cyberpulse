from datetime import datetime, timezone, date
from sqlalchemy import String, Text, DateTime, Integer, BigInteger, Float, Date, Boolean, Index, ForeignKey, UniqueConstraint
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
    nvd_cvss_vector: Mapped[str | None] = mapped_column(String(256), nullable=True)
    nvd_cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    nvd_cwe_ids: Mapped[str] = mapped_column(Text, default="[]")
    nvd_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    nvd_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    nvd_published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    nvd_last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    kev_date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    kev_ransomware_use: Mapped[str | None] = mapped_column(String(32), nullable=True)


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


class IOC(Base):
    __tablename__ = "iocs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ioc_value: Mapped[str] = mapped_column(String(2048), unique=True, index=True)
    ioc_type: Mapped[str] = mapped_column(String(32), index=True)
    source_name: Mapped[str] = mapped_column(String(80), index=True)
    threat_type: Mapped[str] = mapped_column(String(120), default="unknown", index=True)
    malware: Mapped[str | None] = mapped_column(String(240), nullable=True)
    confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reference: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    tags: Mapped[str] = mapped_column(Text, default="[]")
    reporter: Mapped[str | None] = mapped_column(String(160), nullable=True)
    reputation_score: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    freshness_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    source_count: Mapped[int] = mapped_column(Integer, default=1)
    scoring_evidence: Mapped[str] = mapped_column(Text, default="{}")
    scoring_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class IOCSourceObservation(Base):
    __tablename__ = "ioc_source_observations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ioc_id: Mapped[int] = mapped_column(Integer, ForeignKey("iocs.id", ondelete="CASCADE"), index=True)
    source_name: Mapped[str] = mapped_column(String(160), index=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reference: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


Index("uq_ioc_source_observation", IOCSourceObservation.ioc_id, IOCSourceObservation.source_name, unique=True)

class IntelligenceCorrelation(Base):
    __tablename__ = "intelligence_correlations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    correlation_key: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    ioc_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    event_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    attack_object_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    correlation_type: Mapped[str] = mapped_column(String(48), index=True)
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    evidence: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


Index("ix_iocs_type_source", IOC.ioc_type, IOC.source_name)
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
    aliases: Mapped[str] = mapped_column(Text, default="[]")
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


class Watchlist(Base):
    __tablename__ = "watchlists"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class WatchlistItem(Base):
    __tablename__ = "watchlist_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    watchlist_id: Mapped[int] = mapped_column(Integer, ForeignKey("watchlists.id", ondelete="CASCADE"), index=True)
    target_type: Mapped[str] = mapped_column(String(24), index=True)
    target_value: Mapped[str] = mapped_column(String(500))
    label: Mapped[str | None] = mapped_column(String(240), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    __table_args__ = (UniqueConstraint("watchlist_id", "target_type", "target_value", name="uq_watchlist_item_target"),)


class WatchlistAlert(Base):
    __tablename__ = "watchlist_alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    watchlist_id: Mapped[int] = mapped_column(Integer, ForeignKey("watchlists.id", ondelete="CASCADE"), index=True)
    item_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("watchlist_items.id", ondelete="SET NULL"), nullable=True, index=True)
    alert_event_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    match_type: Mapped[str] = mapped_column(String(48))
    matched_entity_id: Mapped[str] = mapped_column(String(160))
    severity: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str] = mapped_column(String(500))
    message: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="[]")
    status: Mapped[str] = mapped_column(String(24), default="new", index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ExternalSurfaceAsset(Base):
    __tablename__ = "external_surface_assets"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    asset_key: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    organization: Mapped[str] = mapped_column(String(160), default="default", index=True)
    root_domain: Mapped[str | None] = mapped_column(String(253), nullable=True, index=True)
    asset_type: Mapped[str] = mapped_column(String(32), index=True)
    asset_value: Mapped[str] = mapped_column(String(512), index=True)
    source_name: Mapped[str] = mapped_column(String(80))
    source_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    status: Mapped[str] = mapped_column(String(24), default="active")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")


class ExternalSurfaceObservation(Base):
    __tablename__ = "external_surface_observations"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    asset_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("external_surface_assets.id", ondelete="CASCADE"), index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_name: Mapped[str] = mapped_column(String(80))
    observation_type: Mapped[str] = mapped_column(String(48), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    source_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)


class ExternalSurfaceAssessment(Base):
    __tablename__ = "external_surface_assessments"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    asset_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("external_surface_assets.id", ondelete="CASCADE"), index=True)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    risk_score: Mapped[float] = mapped_column(Float)
    risk_band: Mapped[str] = mapped_column(String(32), index=True)
    confidence: Mapped[int] = mapped_column(Integer)
    coverage_percent: Mapped[float] = mapped_column(Float)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    factors_json: Mapped[str] = mapped_column(Text, default="{}")
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")


class ResponseCase(Base):
    __tablename__ = "response_cases"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    case_key: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    organization: Mapped[str] = mapped_column(String(160), default="unknown", index=True)
    asset_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("external_surface_assets.id", ondelete="SET NULL"), nullable=True, index=True)
    asset_snapshot_json: Mapped[str] = mapped_column(Text, default="{}")
    evidence_snapshot_json: Mapped[str] = mapped_column(Text, default="{}")
    priority: Mapped[str] = mapped_column(String(24), default="none", index=True)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)
    owner: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    created_by: Mapped[str] = mapped_column(String(160), default="operator")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ResponseCaseAction(Base):
    __tablename__ = "response_case_actions"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    case_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("response_cases.id", ondelete="CASCADE"), index=True)
    action_key: Mapped[str] = mapped_column(String(80))
    category: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(240))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(24), default="planned", index=True)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    approval_status: Mapped[str] = mapped_column(String(24), default="not_required", index=True)
    assignee: Mapped[str | None] = mapped_column(String(160), nullable=True)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result_note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verification_status: Mapped[str] = mapped_column(String(24), default="not_assessed", index=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    verification_note: Mapped[str] = mapped_column(Text, default="")
    __table_args__ = (UniqueConstraint("case_id", "action_key", name="uq_response_case_action_key"),)


class ResponseCaseActivity(Base):
    __tablename__ = "response_case_activity"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    case_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("response_cases.id", ondelete="CASCADE"), index=True)
    action_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("response_case_actions.id", ondelete="SET NULL"), nullable=True, index=True)
    activity_type: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(160), default="operator")
    from_value: Mapped[str | None] = mapped_column(String(500), nullable=True)
    to_value: Mapped[str | None] = mapped_column(String(500), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class RiskPostureSnapshot(Base):
    __tablename__ = "risk_posture_snapshots"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scope_key: Mapped[str] = mapped_column(String(160), default="*", index=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    exposure_risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    coverage_percent: Mapped[float] = mapped_column(Float, default=0)
    asset_count: Mapped[int] = mapped_column(Integer, default=0)
    assessed_asset_count: Mapped[int] = mapped_column(Integer, default=0)
    critical_assets: Mapped[int] = mapped_column(Integer, default=0)
    high_assets: Mapped[int] = mapped_column(Integer, default=0)
    open_cases: Mapped[int] = mapped_column(Integer, default=0)
    overdue_cases: Mapped[int] = mapped_column(Integer, default=0)
    planned_actions: Mapped[int] = mapped_column(Integer, default=0)
    completed_actions: Mapped[int] = mapped_column(Integer, default=0)
    verified_actions: Mapped[int] = mapped_column(Integer, default=0)
    ineffective_actions: Mapped[int] = mapped_column(Integer, default=0)
    awaiting_verification: Mapped[int] = mapped_column(Integer, default=0)
    data_json: Mapped[str] = mapped_column(Text, default="{}")
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)


class CollectorRuntime(Base):
    __tablename__ = "collector_runtime_status"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    process_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    cycle_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cycle_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_cycle_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="starting")
    cycle_number: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_cycle_duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    successful_sources: Mapped[int] = mapped_column(Integer, default=0)
    failed_sources: Mapped[int] = mapped_column(Integer, default=0)
    skipped_sources: Mapped[int] = mapped_column(Integer, default=0)
