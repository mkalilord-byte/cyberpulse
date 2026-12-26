"""Adopt existing CyberPulse databases into Alembic without dropping data.

Revision ID: 20261226_0001
Revises:
Create Date: 2026-12-26
"""
from alembic import op

revision = "20261226_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Register current declarative API tables. create_all is additive: existing
    # tables and their rows are not dropped or recreated.
    from app.db import Base
    from app import models  # noqa: F401 - register model metadata

    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)

    # Additive compatibility changes for databases created by earlier releases.
    for statement in (
        "ALTER TABLE events ADD COLUMN IF NOT EXISTS cvss_score DOUBLE PRECISION",
        "ALTER TABLE events ADD COLUMN IF NOT EXISTS cvss_severity VARCHAR(24)",
        "ALTER TABLE events ADD COLUMN IF NOT EXISTS epss_score DOUBLE PRECISION",
        "ALTER TABLE events ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION",
        "ALTER TABLE events ADD COLUMN IF NOT EXISTS enrichment_checked_at TIMESTAMPTZ",
        "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS reputation_score DOUBLE PRECISION",
        "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS confidence_score DOUBLE PRECISION",
        "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS freshness_score DOUBLE PRECISION",
        "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS source_count INTEGER DEFAULT 1",
        "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS scoring_evidence TEXT DEFAULT '{}'",
        "ALTER TABLE iocs ADD COLUMN IF NOT EXISTS scoring_updated_at TIMESTAMPTZ",
        "ALTER TABLE attack_objects ADD COLUMN IF NOT EXISTS aliases TEXT DEFAULT '[]'",
        """CREATE TABLE IF NOT EXISTS campaign_lifecycle_states (
            hypothesis_id VARCHAR(160) PRIMARY KEY, label VARCHAR(500) NOT NULL,
            status VARCHAR(40) NOT NULL, confidence_score INTEGER NOT NULL DEFAULT 0,
            risk_score DOUBLE PRECISION NULL, signal_count INTEGER NOT NULL DEFAULT 0,
            entity_ids TEXT NOT NULL DEFAULT '[]', first_seen_at TIMESTAMPTZ NOT NULL,
            last_seen_at TIMESTAMPTZ NOT NULL, missed_checks INTEGER NOT NULL DEFAULT 0,
            history TEXT NOT NULL DEFAULT '[]', updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )""",
        """CREATE TABLE IF NOT EXISTS alert_events (
            id BIGSERIAL PRIMARY KEY, fingerprint VARCHAR(64) NOT NULL UNIQUE,
            category VARCHAR(64) NOT NULL, severity VARCHAR(24) NOT NULL,
            title VARCHAR(500) NOT NULL, message TEXT NOT NULL DEFAULT '',
            hypothesis_id VARCHAR(160) NULL, evidence TEXT NOT NULL DEFAULT '[]',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )""",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS correlation_key VARCHAR(512) NOT NULL DEFAULT ''",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS priority_score DOUBLE PRECISION NOT NULL DEFAULT 0",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS priority_band VARCHAR(24) NOT NULL DEFAULT 'low'",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS priority_reasons TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS occurrences INTEGER NOT NULL DEFAULT 1",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
        "ALTER TABLE alert_events ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
        """CREATE TABLE IF NOT EXISTS alert_channel_deliveries (
            id BIGSERIAL PRIMARY KEY,
            event_id BIGINT NOT NULL REFERENCES alert_events(id) ON DELETE CASCADE,
            channel VARCHAR(32) NOT NULL, status VARCHAR(24) NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0, last_attempt_at TIMESTAMPTZ NULL,
            delivered_at TIMESTAMPTZ NULL, last_error TEXT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS strategic_risk_snapshots (
            id BIGSERIAL PRIMARY KEY, generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            payload JSONB NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS risk_delta_states (
            entity_key VARCHAR(180) PRIMARY KEY, entity_type VARCHAR(32) NOT NULL,
            entity_name VARCHAR(500) NOT NULL, previous_score DOUBLE PRECISION NULL,
            current_score DOUBLE PRECISION NOT NULL, delta DOUBLE PRECISION NOT NULL DEFAULT 0,
            direction VARCHAR(24) NOT NULL DEFAULT 'baseline', coverage DOUBLE PRECISION NOT NULL DEFAULT 0,
            last_alerted_score DOUBLE PRECISION NULL, last_alerted_at TIMESTAMPTZ NULL,
            evidence TEXT NOT NULL DEFAULT '{}', history TEXT NOT NULL DEFAULT '[]',
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )""",
        # Retained for duplicate-alert suppression during migration from the
        # legacy collector delivery ledger to the shared alert_events ledger.
        """CREATE TABLE IF NOT EXISTS alert_deliveries (
            id BIGSERIAL PRIMARY KEY, fingerprint VARCHAR(64) NOT NULL UNIQUE,
            category VARCHAR(48) NOT NULL, title VARCHAR(500) NOT NULL,
            delivered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), channels VARCHAR(80) NOT NULL DEFAULT ''
        )""",
        "CREATE INDEX IF NOT EXISTS ix_events_cvss_severity ON events(cvss_severity)",
        "CREATE INDEX IF NOT EXISTS ix_iocs_reputation_score ON iocs(reputation_score)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_correlation_key ON alert_events(correlation_key)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_priority_score ON alert_events(priority_score DESC)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_created_at ON alert_events(created_at DESC)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_category ON alert_events(category)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_severity ON alert_events(severity)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_hypothesis_id ON alert_events(hypothesis_id)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_priority_band ON alert_events(priority_band)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_last_seen_at ON alert_events(last_seen_at DESC)",
        "CREATE INDEX IF NOT EXISTS ix_alert_events_updated_at ON alert_events(updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS ix_alert_channel_deliveries_event_id ON alert_channel_deliveries(event_id)",
        "CREATE INDEX IF NOT EXISTS ix_alert_channel_deliveries_channel ON alert_channel_deliveries(channel)",
        "CREATE INDEX IF NOT EXISTS ix_alert_channel_deliveries_status ON alert_channel_deliveries(status)",
        "CREATE INDEX IF NOT EXISTS ix_alert_deliveries_category ON alert_deliveries(category)",
        "CREATE INDEX IF NOT EXISTS ix_alert_deliveries_event_channel ON alert_channel_deliveries(event_id, channel)",
        "CREATE INDEX IF NOT EXISTS ix_campaign_lifecycle_states_status ON campaign_lifecycle_states(status)",
        "CREATE INDEX IF NOT EXISTS ix_campaign_lifecycle_updated_at ON campaign_lifecycle_states(updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS ix_strategic_risk_snapshots_generated_at ON strategic_risk_snapshots(generated_at DESC)",
        "CREATE INDEX IF NOT EXISTS ix_risk_delta_states_entity_type ON risk_delta_states(entity_type)",
        "CREATE INDEX IF NOT EXISTS ix_risk_delta_states_updated_at ON risk_delta_states(updated_at DESC)",
        "CREATE INDEX IF NOT EXISTS ix_risk_delta_states_direction ON risk_delta_states(direction)",
    ):
        op.execute(statement)


def downgrade() -> None:
    raise RuntimeError(
        "CyberPulse schema baseline is intentionally irreversible: "
        "use a reviewed forward migration to preserve production data."
    )
