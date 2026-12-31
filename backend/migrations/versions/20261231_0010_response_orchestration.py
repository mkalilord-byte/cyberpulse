"""Persist response cases, analyst action plans and append-only case activity.

Revision ID: 20261231_0010
Revises: 20261231_0009
"""
from alembic import op

revision = "20261231_0010"
down_revision = "20261231_0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS response_cases (
            id BIGSERIAL PRIMARY KEY,
            case_key VARCHAR(40) NOT NULL UNIQUE,
            title VARCHAR(300) NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            organization VARCHAR(160) NOT NULL DEFAULT 'unknown',
            asset_id BIGINT NULL REFERENCES external_surface_assets(id) ON DELETE SET NULL,
            asset_snapshot_json TEXT NOT NULL DEFAULT '{}',
            evidence_snapshot_json TEXT NOT NULL DEFAULT '{}',
            priority VARCHAR(24) NOT NULL DEFAULT 'none'
                CHECK (priority IN ('critical','high','moderate','contextual','none')),
            status VARCHAR(32) NOT NULL DEFAULT 'open'
                CHECK (status IN ('open','triaged','in_progress','pending_approval','mitigated','accepted_risk','closed')),
            owner VARCHAR(160) NULL,
            due_at TIMESTAMPTZ NULL,
            created_by VARCHAR(160) NOT NULL DEFAULT 'operator',
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            resolved_at TIMESTAMPTZ NULL
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_cases_status_priority ON response_cases(status, priority)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_cases_org_updated ON response_cases(organization, updated_at DESC)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_cases_due_status ON response_cases(due_at, status)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_cases_asset ON response_cases(asset_id)")

    op.execute("""
        CREATE TABLE IF NOT EXISTS response_case_actions (
            id BIGSERIAL PRIMARY KEY,
            case_id BIGINT NOT NULL REFERENCES response_cases(id) ON DELETE CASCADE,
            action_key VARCHAR(80) NOT NULL,
            category VARCHAR(32) NOT NULL,
            title VARCHAR(240) NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status VARCHAR(24) NOT NULL DEFAULT 'planned'
                CHECK (status IN ('planned','in_progress','completed','waived')),
            requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
            approval_status VARCHAR(24) NOT NULL DEFAULT 'not_required'
                CHECK (approval_status IN ('not_required','pending','approved','rejected')),
            assignee VARCHAR(160) NULL,
            due_at TIMESTAMPTZ NULL,
            result_note TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            completed_at TIMESTAMPTZ NULL,
            UNIQUE (case_id, action_key)
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_case_actions_case_status ON response_case_actions(case_id, status)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_case_actions_approval ON response_case_actions(approval_status, requires_approval)")

    op.execute("""
        CREATE TABLE IF NOT EXISTS response_case_activity (
            id BIGSERIAL PRIMARY KEY,
            case_id BIGINT NOT NULL REFERENCES response_cases(id) ON DELETE CASCADE,
            action_id BIGINT NULL REFERENCES response_case_actions(id) ON DELETE SET NULL,
            activity_type VARCHAR(64) NOT NULL,
            actor VARCHAR(160) NOT NULL DEFAULT 'operator',
            from_value VARCHAR(500) NULL,
            to_value VARCHAR(500) NULL,
            note TEXT NOT NULL DEFAULT '',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_response_case_activity_case_time ON response_case_activity(case_id, created_at DESC, id DESC)")


def downgrade() -> None:
    raise RuntimeError("Response cases and their audit history are retained evidence; use a reviewed forward migration.")
