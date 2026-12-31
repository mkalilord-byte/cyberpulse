"""Track continuous external risk posture and verified remediation outcomes.

Revision ID: 20261231_0011
Revises: 20261231_0010
"""
from alembic import op

revision = "20261231_0011"
down_revision = "20261231_0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE response_case_actions
        ADD COLUMN IF NOT EXISTS verification_status VARCHAR(24) NOT NULL DEFAULT 'not_assessed'
            CHECK (verification_status IN ('not_assessed','verified','ineffective')),
        ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ NULL,
        ADD COLUMN IF NOT EXISTS verified_by VARCHAR(160) NULL,
        ADD COLUMN IF NOT EXISTS verification_note TEXT NOT NULL DEFAULT ''
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_case_actions_verification ON response_case_actions(verification_status, completed_at)")

    op.execute("""
        CREATE TABLE IF NOT EXISTS risk_posture_snapshots (
            id BIGSERIAL PRIMARY KEY,
            scope_key VARCHAR(160) NOT NULL DEFAULT '*',
            captured_at TIMESTAMPTZ NOT NULL,
            exposure_risk_score DOUBLE PRECISION NULL
                CHECK (exposure_risk_score IS NULL OR (exposure_risk_score >= 0 AND exposure_risk_score <= 100)),
            coverage_percent DOUBLE PRECISION NOT NULL DEFAULT 0
                CHECK (coverage_percent >= 0 AND coverage_percent <= 100),
            asset_count INTEGER NOT NULL DEFAULT 0,
            assessed_asset_count INTEGER NOT NULL DEFAULT 0,
            critical_assets INTEGER NOT NULL DEFAULT 0,
            high_assets INTEGER NOT NULL DEFAULT 0,
            open_cases INTEGER NOT NULL DEFAULT 0,
            overdue_cases INTEGER NOT NULL DEFAULT 0,
            planned_actions INTEGER NOT NULL DEFAULT 0,
            completed_actions INTEGER NOT NULL DEFAULT 0,
            verified_actions INTEGER NOT NULL DEFAULT 0,
            ineffective_actions INTEGER NOT NULL DEFAULT 0,
            awaiting_verification INTEGER NOT NULL DEFAULT 0,
            data_json TEXT NOT NULL DEFAULT '{}',
            fingerprint VARCHAR(64) NOT NULL UNIQUE
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_risk_posture_scope_time ON risk_posture_snapshots(scope_key, captured_at DESC, id DESC)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_risk_posture_time ON risk_posture_snapshots(captured_at DESC)")


def downgrade() -> None:
    raise RuntimeError("Risk posture snapshots and remediation verification evidence are retained audit records; use a reviewed forward migration.")
