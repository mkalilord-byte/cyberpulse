"""Persist threat-informed external exposure assessment snapshots.

Revision ID: 20261230_0007
Revises: 20261230_0006
"""
from alembic import op

revision = "20261230_0007"
down_revision = "20261230_0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS external_surface_assessments (
            id BIGSERIAL PRIMARY KEY,
            asset_id BIGINT NOT NULL REFERENCES external_surface_assets(id) ON DELETE CASCADE,
            assessed_at TIMESTAMPTZ NOT NULL,
            risk_score DOUBLE PRECISION NOT NULL,
            risk_band VARCHAR(32) NOT NULL,
            confidence INTEGER NOT NULL,
            coverage_percent DOUBLE PRECISION NOT NULL,
            fingerprint VARCHAR(64) NOT NULL UNIQUE,
            factors_json TEXT NOT NULL DEFAULT '{}',
            evidence_json TEXT NOT NULL DEFAULT '{}'
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_assessments_asset_time ON external_surface_assessments (asset_id, assessed_at DESC)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_assessments_band_time ON external_surface_assessments (risk_band, assessed_at DESC)")


def downgrade() -> None:
    raise RuntimeError("External exposure assessment history is retained evidence; use a reviewed forward migration.")
