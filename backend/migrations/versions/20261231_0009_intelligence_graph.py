"""Persistent graph entities, evidence-backed edges and snapshot history."""
from alembic import op

revision = "20261231_0009"
down_revision = "20261230_0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS intelligence_graph_nodes (
            id VARCHAR(300) PRIMARY KEY,
            node_type VARCHAR(48) NOT NULL,
            label VARCHAR(500) NOT NULL,
            external_id VARCHAR(240),
            attributes_json TEXT NOT NULL DEFAULT '{}',
            first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
            last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
            active BOOLEAN NOT NULL DEFAULT TRUE
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_graph_nodes_type_label ON intelligence_graph_nodes(node_type, label)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS intelligence_graph_edges (
            id VARCHAR(300) PRIMARY KEY,
            source_id VARCHAR(300) NOT NULL REFERENCES intelligence_graph_nodes(id) ON DELETE CASCADE,
            target_id VARCHAR(300) NOT NULL REFERENCES intelligence_graph_nodes(id) ON DELETE CASCADE,
            relationship VARCHAR(80) NOT NULL,
            confidence INTEGER NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
            evidence_json TEXT NOT NULL DEFAULT '{}',
            first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
            last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
            active BOOLEAN NOT NULL DEFAULT TRUE
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_graph_edges_source ON intelligence_graph_edges(source_id, active)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_graph_edges_target ON intelligence_graph_edges(target_id, active)")
    op.execute("""
        CREATE TABLE IF NOT EXISTS intelligence_graph_snapshots (
            id BIGSERIAL PRIMARY KEY,
            captured_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            node_count INTEGER NOT NULL,
            edge_count INTEGER NOT NULL,
            source_counts_json TEXT NOT NULL DEFAULT '{}'
        )
    """)


def downgrade() -> None:
    raise RuntimeError("Graph history is retained; use a reviewed forward migration.")
