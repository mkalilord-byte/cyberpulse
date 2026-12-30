"""Add persistent threat watchlists and monitoring alert history.

Revision ID: 20261230_0005
Revises: 20261227_0004
"""
from alembic import op

revision = "20261230_0005"
down_revision = "20261227_0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Idempotent DDL also protects deployments where multiple API workers
    # begin startup migrations at nearly the same time.
    op.execute("""
        CREATE TABLE IF NOT EXISTS watchlists (
            id SERIAL PRIMARY KEY,
            name VARCHAR(160) NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_watchlists_enabled ON watchlists (enabled)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS watchlist_items (
            id SERIAL PRIMARY KEY,
            watchlist_id INTEGER NOT NULL REFERENCES watchlists(id) ON DELETE CASCADE,
            target_type VARCHAR(24) NOT NULL,
            target_value VARCHAR(500) NOT NULL,
            label VARCHAR(240) NULL,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL,
            CONSTRAINT uq_watchlist_item_target UNIQUE (watchlist_id, target_type, target_value)
        )
    """)
    op.execute("""
        CREATE INDEX IF NOT EXISTS ix_watchlist_items_watchlist_enabled
        ON watchlist_items (watchlist_id, enabled)
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS watchlist_alerts (
            id SERIAL PRIMARY KEY,
            watchlist_id INTEGER NOT NULL REFERENCES watchlists(id) ON DELETE CASCADE,
            item_id INTEGER NULL REFERENCES watchlist_items(id) ON DELETE SET NULL,
            alert_event_id BIGINT NULL REFERENCES alert_events(id) ON DELETE SET NULL,
            fingerprint VARCHAR(64) NOT NULL UNIQUE,
            match_type VARCHAR(48) NOT NULL,
            matched_entity_id VARCHAR(160) NOT NULL,
            severity VARCHAR(24) NOT NULL,
            title VARCHAR(500) NOT NULL,
            message TEXT NOT NULL DEFAULT '',
            evidence TEXT NOT NULL DEFAULT '[]',
            status VARCHAR(24) NOT NULL DEFAULT 'new',
            detected_at TIMESTAMPTZ NOT NULL,
            acknowledged_at TIMESTAMPTZ NULL
        )
    """)
    op.execute("""
        CREATE INDEX IF NOT EXISTS ix_watchlist_alerts_watchlist_detected
        ON watchlist_alerts (watchlist_id, detected_at)
    """)
    op.execute("""
        CREATE INDEX IF NOT EXISTS ix_watchlist_alerts_status_detected
        ON watchlist_alerts (status, detected_at)
    """)


def downgrade() -> None:
    raise RuntimeError("Watchlist monitoring history is retained evidence; use a reviewed forward migration.")
