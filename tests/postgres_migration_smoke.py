"""PostgreSQL migration and collector compatibility smoke test for CI."""
import os
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "collector"))

base_url = make_url(os.environ["DATABASE_URL"])
clean_url = base_url.render_as_string(hide_password=False)
legacy_database = "cyberpulse_legacy_ci"
legacy_url = base_url.set(database=legacy_database).render_as_string(hide_password=False)
admin_url = base_url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False)

from app.db import Base  # noqa: E402
from app import models  # noqa: F401,E402
from app.main import app  # noqa: E402

# Fresh install: API startup owns and applies the Alembic migration.
with TestClient(app) as client:
    health = client.get("/api/health")
    assert health.status_code == 200, health.text
    assert health.json().get("database") == "connected", health.json()
    delta = client.get("/api/strategic-risk/delta")
    assert delta.status_code == 200, delta.text
    assert delta.json().get("comparison_available") is False, delta.json()
    assert delta.json().get("available_snapshots") == 0, delta.json()
    early_warning = client.get("/api/fusion/early-warning")
    assert early_warning.status_code == 200, early_warning.text
    assert early_warning.json().get("latest") is None, early_warning.json()
    entity_warning = client.get("/api/fusion/early-warning/entities")
    assert entity_warning.status_code == 200, entity_warning.text

clean_engine = create_engine(clean_url, pool_pre_ping=True)
with clean_engine.connect() as connection:
    revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert revision == "20261226_0002", revision
    tables = set(inspect(connection).get_table_names())
    expected = {
        "events", "iocs", "attack_objects", "attack_relationships",
        "intelligence_correlations", "collector_runs", "collector_runtime_status",
        "campaign_lifecycle_states", "alert_deliveries", "alert_events",
        "alert_channel_deliveries", "strategic_risk_snapshots", "risk_delta_states",
        "early_warning_snapshots", "early_warning_entity_states",
    }
    assert expected <= tables, sorted(expected - tables)

# Existing installation simulation: create the pre-migration ORM schema, remove
# representative later-added columns, and seed records in both old and shared
# alert tables. Upgrade must add columns and preserve all existing records.
import psycopg  # noqa: E402

with psycopg.connect(admin_url, autocommit=True) as admin:
    admin.execute(f'DROP DATABASE IF EXISTS "{legacy_database}" WITH (FORCE)')
    admin.execute(f'CREATE DATABASE "{legacy_database}"')

legacy_engine = create_engine(legacy_url, pool_pre_ping=True)
Base.metadata.create_all(bind=legacy_engine, checkfirst=True)
with legacy_engine.begin() as connection:
    connection.execute(text("DROP INDEX IF EXISTS ix_iocs_reputation_score"))
    connection.execute(text(
        "ALTER TABLE events DROP COLUMN cvss_score, DROP COLUMN cvss_severity, "
        "DROP COLUMN epss_score, DROP COLUMN epss_percentile, DROP COLUMN enrichment_checked_at"
    ))
    connection.execute(text(
        "ALTER TABLE iocs DROP COLUMN reputation_score, DROP COLUMN confidence_score, "
        "DROP COLUMN freshness_score, DROP COLUMN source_count, DROP COLUMN scoring_evidence, "
        "DROP COLUMN scoring_updated_at"
    ))
    connection.execute(text("ALTER TABLE attack_objects DROP COLUMN aliases"))
    connection.execute(text(
        "INSERT INTO events (source_key, source_name, category, title, summary, url, severity, confidence, collected_at) "
        "VALUES ('legacy-preserved-event', 'Legacy feed', 'news', 'Legacy event survives migration', '', "
        "'https://example.invalid/legacy', 'info', 'high', NOW())"
    ))
    connection.execute(text("""
        CREATE TABLE alert_events (
            id BIGSERIAL PRIMARY KEY,
            fingerprint VARCHAR(64) NOT NULL UNIQUE,
            category VARCHAR(64) NOT NULL,
            severity VARCHAR(24) NOT NULL,
            title VARCHAR(500) NOT NULL,
            message TEXT NOT NULL DEFAULT '',
            hypothesis_id VARCHAR(160) NULL,
            evidence TEXT NOT NULL DEFAULT '[]',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    connection.execute(text(
        "INSERT INTO alert_events (fingerprint, category, severity, title) "
        "VALUES ('legacy-alert-preserved', 'legacy', 'medium', 'Legacy alert survives migration')"
    ))

os.environ["DATABASE_URL"] = legacy_url
config = Config(str(ROOT / "backend" / "alembic.ini"))
config.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
command.upgrade(config, "head")
command.upgrade(config, "head")  # repeated upgrade must be a no-op

with legacy_engine.connect() as connection:
    assert connection.execute(text(
        "SELECT title FROM events WHERE source_key='legacy-preserved-event'"
    )).scalar_one() == "Legacy event survives migration"
    assert connection.execute(text(
        "SELECT title FROM alert_events WHERE fingerprint='legacy-alert-preserved'"
    )).scalar_one() == "Legacy alert survives migration"
    event_columns = {column["name"] for column in inspect(connection).get_columns("events")}
    assert {"cvss_score", "cvss_severity", "epss_score", "epss_percentile", "enrichment_checked_at"} <= event_columns
    alert_columns = {column["name"] for column in inspect(connection).get_columns("alert_events")}
    assert {"correlation_key", "priority_score", "priority_band", "priority_reasons",
            "occurrences", "first_seen_at", "last_seen_at", "updated_at"} <= alert_columns
legacy_engine.dispose()

# Collector must consume the migrated schema, not create/alter tables itself.
os.environ["DATABASE_URL"] = clean_url
import main as collector_main  # noqa: E402

collector_main.initialize_database()
collector_main.update_runtime("ci_smoke")
with collector_main.Session() as session:
    runtime = session.get(collector_main.CollectorRuntime, 1)
    assert runtime is not None and runtime.status == "ci_smoke"
    session.add(collector_main.Event(
        source_key="ci-collector-schema-smoke",
        source_name="CI schema smoke",
        category="news",
        title="Collector persistence smoke test",
        summary="",
        url="https://example.invalid/collector-smoke",
        severity="info",
        confidence="high",
    ))
    session.add(collector_main.CollectorRun(
        source_name="CI schema smoke", status="success", items_before=0, items_after=1
    ))
    session.commit()
    assert session.query(collector_main.Event).filter_by(
        source_key="ci-collector-schema-smoke"
    ).count() == 1
    assert session.query(collector_main.CollectorRun).filter_by(
        source_name="CI schema smoke"
    ).count() == 1

clean_engine.dispose()
print("PostgreSQL migration and collector smoke tests passed (fresh + legacy schemas).")
