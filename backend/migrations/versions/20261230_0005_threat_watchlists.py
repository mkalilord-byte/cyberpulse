"""Add persistent threat watchlists and monitoring alert history.

Revision ID: 20261230_0005
Revises: 20261227_0004
"""
from alembic import op
import sqlalchemy as sa

revision = "20261230_0005"
down_revision = "20261227_0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "watchlists",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_watchlists_enabled", "watchlists", ["enabled"])
    op.create_table(
        "watchlist_items",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("watchlist_id", sa.Integer(), sa.ForeignKey("watchlists.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_type", sa.String(24), nullable=False),
        sa.Column("target_value", sa.String(500), nullable=False),
        sa.Column("label", sa.String(240), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("watchlist_id", "target_type", "target_value", name="uq_watchlist_item_target"),
    )
    op.create_index("ix_watchlist_items_watchlist_enabled", "watchlist_items", ["watchlist_id", "enabled"])
    op.create_table(
        "watchlist_alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("watchlist_id", sa.Integer(), sa.ForeignKey("watchlists.id", ondelete="CASCADE"), nullable=False),
        sa.Column("item_id", sa.Integer(), sa.ForeignKey("watchlist_items.id", ondelete="SET NULL"), nullable=True),
        sa.Column("alert_event_id", sa.BigInteger(), sa.ForeignKey("alert_events.id", ondelete="SET NULL"), nullable=True),
        sa.Column("fingerprint", sa.String(64), nullable=False, unique=True),
        sa.Column("match_type", sa.String(48), nullable=False),
        sa.Column("matched_entity_id", sa.String(160), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("message", sa.Text(), nullable=False, server_default=""),
        sa.Column("evidence", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("status", sa.String(24), nullable=False, server_default="new"),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_watchlist_alerts_watchlist_detected", "watchlist_alerts", ["watchlist_id", "detected_at"])
    op.create_index("ix_watchlist_alerts_status_detected", "watchlist_alerts", ["status", "detected_at"])


def downgrade() -> None:
    raise RuntimeError("Watchlist monitoring history is retained evidence; use a reviewed forward migration.")
