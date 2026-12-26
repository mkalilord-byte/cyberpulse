"""Create persistent global and entity-level early-warning state.

Revision ID: 20261226_0002
Revises: 20261226_0001
Create Date: 2026-12-26
"""
from alembic import op

revision = "20261226_0002"
down_revision = "20261226_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS early_warning_snapshots (
            id BIGSERIAL PRIMARY KEY,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            score DOUBLE PRECISION NOT NULL DEFAULT 0,
            band VARCHAR(24) NOT NULL DEFAULT 'watch',
            confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
            coverage DOUBLE PRECISION NOT NULL DEFAULT 0,
            metrics TEXT NOT NULL DEFAULT '{}',
            signals TEXT NOT NULL DEFAULT '[]',
            alert_triggered BOOLEAN NOT NULL DEFAULT FALSE,
            baseline_mature BOOLEAN NOT NULL DEFAULT FALSE,
            method_version VARCHAR(32) NOT NULL DEFAULT 'early-warning-v1'
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS early_warning_entity_states (
            entity_key VARCHAR(240) PRIMARY KEY,
            entity_type VARCHAR(32) NOT NULL,
            entity_name VARCHAR(500) NOT NULL,
            score DOUBLE PRECISION NOT NULL DEFAULT 0,
            band VARCHAR(24) NOT NULL DEFAULT 'watch',
            confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
            coverage DOUBLE PRECISION NOT NULL DEFAULT 0,
            strategic_score DOUBLE PRECISION NULL,
            strategic_delta DOUBLE PRECISION NULL,
            metrics TEXT NOT NULL DEFAULT '{}',
            signals TEXT NOT NULL DEFAULT '[]',
            evidence TEXT NOT NULL DEFAULT '[]',
            history TEXT NOT NULL DEFAULT '[]',
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """)
    # Older Phase 8 previews may have created the table before the evidence
    # column was added. Keep this migration safe for those installations too.
    op.execute("ALTER TABLE early_warning_entity_states ADD COLUMN IF NOT EXISTS evidence TEXT NOT NULL DEFAULT '[]'")
    for statement in (
        "CREATE INDEX IF NOT EXISTS ix_early_warning_created_at ON early_warning_snapshots(created_at DESC)",
        "CREATE INDEX IF NOT EXISTS ix_early_warning_snapshots_band ON early_warning_snapshots(band)",
        "CREATE INDEX IF NOT EXISTS ix_early_warning_entity_type ON early_warning_entity_states(entity_type)",
        "CREATE INDEX IF NOT EXISTS ix_early_warning_entity_name ON early_warning_entity_states(entity_name)",
        "CREATE INDEX IF NOT EXISTS ix_early_warning_entity_band ON early_warning_entity_states(band)",
        "CREATE INDEX IF NOT EXISTS ix_early_warning_entity_type_score ON early_warning_entity_states(entity_type, score DESC)",
        "CREATE INDEX IF NOT EXISTS ix_early_warning_entity_updated ON early_warning_entity_states(updated_at DESC)",
    ):
        op.execute(statement)


def downgrade() -> None:
    raise RuntimeError(
        "Early-warning history is persistent intelligence data; "
        "use a reviewed forward migration rather than a destructive downgrade."
    )
