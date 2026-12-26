"""Persist individual IOC source observations for auditable corroboration.

Revision ID: 20261226_0003
Revises: 20261226_0002
Create Date: 2026-12-26
"""
from alembic import op

revision = "20261226_0003"
down_revision = "20261226_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS ioc_source_observations (
            id BIGSERIAL PRIMARY KEY,
            ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
            source_name VARCHAR(160) NOT NULL,
            confidence DOUBLE PRECISION NULL,
            first_seen TIMESTAMPTZ NULL,
            last_seen TIMESTAMPTZ NULL,
            reference VARCHAR(2048) NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """)
    op.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_ioc_source_observation
        ON ioc_source_observations(ioc_id, source_name)
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_ioc_source_observations_source ON ioc_source_observations(source_name)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_ioc_source_observations_ioc ON ioc_source_observations(ioc_id)")
    # Conservative backfill: legacy aggregated names are split into individual
    # source rows; unknown per-source details remain NULL rather than fabricated.
    op.execute("""
        INSERT INTO ioc_source_observations
            (ioc_id, source_name, confidence, first_seen, last_seen, reference, metadata_json, observed_at)
        SELECT i.id, trim(src), i.confidence, i.first_seen, i.last_seen, i.reference,
               '{}'::text, COALESCE(i.updated_at, NOW())
        FROM iocs i
        CROSS JOIN LATERAL unnest(string_to_array(COALESCE(i.source_name, ''), ' | ')) AS src
        WHERE trim(src) <> ''
        ON CONFLICT (ioc_id, source_name) DO NOTHING
    """)


def downgrade() -> None:
    raise RuntimeError(
        "IOC source observations are provenance data; use a reviewed forward migration "
        "rather than a destructive downgrade."
    )
