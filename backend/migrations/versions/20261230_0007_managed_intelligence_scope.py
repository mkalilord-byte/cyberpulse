"""Persist administrator-managed intelligence scope and entities.

Revision ID: 20261230_0008
Revises: 20261230_0007
"""
from alembic import op

revision = "20261230_0008"
down_revision = "20261230_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS external_surface_scope_targets (
            id BIGSERIAL PRIMARY KEY,
            organization VARCHAR(160) NOT NULL,
            target_type VARCHAR(16) NOT NULL CHECK (target_type IN ('domain','ip')),
            target_value VARCHAR(253) NOT NULL,
            description VARCHAR(500) NOT NULL DEFAULT '',
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE (organization, target_type, target_value)
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_surface_scope_enabled ON external_surface_scope_targets (enabled, target_type)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS org_intel_custom_organizations (
            id BIGSERIAL PRIMARY KEY,
            name VARCHAR(160) NOT NULL,
            slug VARCHAR(180) NOT NULL UNIQUE,
            aliases_json TEXT NOT NULL DEFAULT '[]',
            sector VARCHAR(120) NOT NULL DEFAULT 'Unclassified',
            hq_country VARCHAR(120) NULL,
            domains_json TEXT NOT NULL DEFAULT '[]',
            description VARCHAR(2000) NOT NULL DEFAULT '',
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS org_intel_custom_countries (
            id BIGSERIAL PRIMARY KEY,
            name VARCHAR(120) NOT NULL,
            iso_code VARCHAR(2) NOT NULL UNIQUE,
            aliases_json TEXT NOT NULL DEFAULT '[]',
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)


def downgrade() -> None:
    raise RuntimeError("Managed intelligence scope is persistent user configuration; use a reviewed forward migration.")
