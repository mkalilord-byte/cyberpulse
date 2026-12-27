"""Persist enriched NVD and CISA KEV vulnerability metadata.

Revision ID: 20261227_0004
Revises: 20261226_0003
Create Date: 2026-12-27
"""
from alembic import op

revision = "20261227_0004"
down_revision = "20261226_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE events
            ADD COLUMN IF NOT EXISTS nvd_cvss_vector VARCHAR(256),
            ADD COLUMN IF NOT EXISTS nvd_cvss_version VARCHAR(16),
            ADD COLUMN IF NOT EXISTS nvd_cwe_ids TEXT NOT NULL DEFAULT '[]',
            ADD COLUMN IF NOT EXISTS nvd_description TEXT,
            ADD COLUMN IF NOT EXISTS nvd_status VARCHAR(32),
            ADD COLUMN IF NOT EXISTS nvd_published_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS nvd_last_modified TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS kev_date_added DATE,
            ADD COLUMN IF NOT EXISTS kev_due_date DATE,
            ADD COLUMN IF NOT EXISTS kev_required_action TEXT,
            ADD COLUMN IF NOT EXISTS kev_ransomware_use VARCHAR(32)
    """)
    op.execute("""
        UPDATE events
        SET kev_date_added = COALESCE(kev_date_added, published_at::date)
        WHERE category = 'vulnerability'
          AND source_name ILIKE '%CISA KEV%'
          AND published_at IS NOT NULL
    """)


def downgrade() -> None:
    raise RuntimeError(
        "Vulnerability enrichment metadata is retained source evidence; "
        "use a reviewed forward migration rather than a destructive downgrade."
    )
