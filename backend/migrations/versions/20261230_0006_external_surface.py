"""Add passive external attack surface inventory and observation history.

Revision ID: 20261230_0006
Revises: 20261230_0005
"""
from alembic import op

revision = "20261230_0006"
down_revision = "20261230_0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS external_surface_assets (
            id BIGSERIAL PRIMARY KEY,
            asset_key VARCHAR(512) NOT NULL UNIQUE,
            organization VARCHAR(160) NOT NULL DEFAULT 'default',
            root_domain VARCHAR(253) NULL,
            asset_type VARCHAR(32) NOT NULL,
            asset_value VARCHAR(512) NOT NULL,
            source_name VARCHAR(80) NOT NULL,
            source_url VARCHAR(2048) NULL,
            first_seen TIMESTAMPTZ NOT NULL,
            last_seen TIMESTAMPTZ NOT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'active',
            confidence INTEGER NOT NULL DEFAULT 50,
            risk_score DOUBLE PRECISION NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}'
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_assets_org_type ON external_surface_assets (organization, asset_type)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_assets_root_domain ON external_surface_assets (root_domain)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_assets_last_seen ON external_surface_assets (last_seen)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_assets_value ON external_surface_assets (asset_value)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS external_surface_observations (
            id BIGSERIAL PRIMARY KEY,
            asset_id BIGINT NOT NULL REFERENCES external_surface_assets(id) ON DELETE CASCADE,
            observed_at TIMESTAMPTZ NOT NULL,
            source_name VARCHAR(80) NOT NULL,
            observation_type VARCHAR(48) NOT NULL,
            fingerprint VARCHAR(64) NOT NULL UNIQUE,
            evidence_json TEXT NOT NULL DEFAULT '{}',
            source_url VARCHAR(2048) NULL
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_observations_asset_time ON external_surface_observations (asset_id, observed_at DESC)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_observations_type_time ON external_surface_observations (observation_type, observed_at DESC)")


def downgrade() -> None:
    raise RuntimeError("External attack-surface observations are retained evidence; use a reviewed forward migration.")
