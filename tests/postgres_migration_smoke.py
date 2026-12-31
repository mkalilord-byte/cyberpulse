"""PostgreSQL migration and collector compatibility smoke test for CI."""
import os
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "collector"))

base_url = make_url(os.environ["DATABASE_URL"])
clean_url = base_url.render_as_string(hide_password=False)
legacy_database = "cyberpulse_legacy_ci"
legacy_url = base_url.set(database=legacy_database).render_as_string(hide_password=False)
admin_url = base_url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False)

from app.db import Base, SessionLocal  # noqa: E402
from app import models  # noqa: F401,E402
from app.main import app  # noqa: E402

os.environ["WATCHLISTS_WRITE_TOKEN"] = "ci-watchlist-secret"
os.environ["RESPONSE_CASES_WRITE_TOKEN"] = "ci-response-case-secret"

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
    surface_summary = client.get("/api/surface/summary")
    assert surface_summary.status_code == 200, surface_summary.text
    assert surface_summary.json()["total_assets"] == 0
    assert client.get("/api/surface/assets").status_code == 200
    assert client.get("/api/surface/organizations").status_code == 200

    # Exercise public watchlist reads and token-protected administration.
    watchlist_read = client.get("/api/watchlists")
    assert watchlist_read.status_code == 200 and watchlist_read.json()["count"] == 0
    denied_watchlist = client.post("/api/watchlists", json={"name": "CI Watchlist"})
    assert denied_watchlist.status_code == 403, denied_watchlist.text
    created_watchlist = client.post("/api/watchlists",
        headers={"X-Watchlists-Token": "ci-watchlist-secret"},
        json={"name": "CI Watchlist", "description": "PostgreSQL API integration coverage"})
    assert created_watchlist.status_code == 201, created_watchlist.text
    watchlist_id = created_watchlist.json()["id"]
    created_target = client.post(f"/api/watchlists/{watchlist_id}/items",
        headers={"X-Watchlists-Token": "ci-watchlist-secret"},
        json={"target_type": "cve", "target_value": "cve-2026-99999"})
    assert created_target.status_code == 201, created_target.text
    assert created_target.json()["target_value"] == "CVE-2026-99999"
    assert client.get("/api/watchlists").json()["items"][0]["item_count"] == 1

    # Exercise IOC lifecycle API against real PostgreSQL rows and date boundaries.
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        fresh_ioc = models.IOC(ioc_value="ci-fresh.example", ioc_type="domain", source_name="ThreatFox",
                       first_seen=now - timedelta(days=40), last_seen=now - timedelta(days=2))
        stale_ioc = models.IOC(ioc_value="ci-stale.example", ioc_type="domain", source_name="URLhaus",
                       first_seen=now - timedelta(days=120), last_seen=now - timedelta(days=45))
        db.add_all([
            fresh_ioc, stale_ioc,
            models.CollectorRun(source_name="CI feed", status="success",
                started_at=now - timedelta(minutes=3), finished_at=now - timedelta(minutes=2),
                items_before=10, items_after=12),
            models.CollectorRun(source_name="CI feed", status="failed",
                started_at=now - timedelta(minutes=1), finished_at=now,
                items_before=12, items_after=12, error="synthetic test failure"),
        ])
        db.flush()
        db.add_all([
            models.IOCSourceObservation(ioc_id=fresh_ioc.id, source_name="ThreatFox",
                confidence=85, first_seen=now - timedelta(days=40), last_seen=now - timedelta(days=2),
                reference="https://threatfox.abuse.ch/", metadata_json='{"feed":"ThreatFox"}'),
            models.IOCSourceObservation(ioc_id=fresh_ioc.id, source_name="URLhaus",
                confidence=75, first_seen=now - timedelta(days=5), last_seen=now - timedelta(days=1),
                reference="https://urlhaus.abuse.ch/", metadata_json='{"feed":"URLhaus"}'),
        ])
        surface_asset = models.ExternalSurfaceAsset(
            asset_key="ci:domain:example.org", organization="CI Org", root_domain="example.org",
            asset_type="domain", asset_value="example.org", source_name="RDAP",
            source_url="https://rdap.org/domain/example.org", first_seen=now, last_seen=now,
            status="active", confidence=90, metadata_json='{"registrar":"CI"}')
        db.add(surface_asset)
        db.flush()
        db.add(models.ExternalSurfaceObservation(asset_id=surface_asset.id, observed_at=now,
            source_name="RDAP", observation_type="rdap_domain_registration", fingerprint="a"*64,
            evidence_json='{"domain":"example.org"}', source_url="https://rdap.org/domain/example.org"))
        db.add(models.ExternalSurfaceAssessment(asset_id=surface_asset.id, assessed_at=now,
            risk_score=78.0, risk_band="high", confidence=85, coverage_percent=75.0,
            fingerprint="b"*64, factors_json='{"cisa_kev":25,"cvss":30}',
            evidence_json='{"matched_cves":["CVE-2026-99999"]}'))
        surface_asset.risk_score = 78.0
        db.commit()
    lifecycle_summary = client.get("/api/iocs/lifecycle/summary")
    assert lifecycle_summary.status_code == 200, lifecycle_summary.text
    assert lifecycle_summary.json()["states"]["fresh"] == 1, lifecycle_summary.json()
    assert lifecycle_summary.json()["states"]["stale"] == 1, lifecycle_summary.json()
    fresh_iocs = client.get("/api/iocs/lifecycle?status=fresh")
    assert fresh_iocs.status_code == 200, fresh_iocs.text
    assert fresh_iocs.json()["total"] == 1, fresh_iocs.json()
    assert fresh_iocs.json()["items"][0]["ioc"] == "ci-fresh.example"
    fresh_id = fresh_iocs.json()["items"][0]["id"]
    source_evidence = client.get(f"/api/iocs/{fresh_id}/sources")
    assert source_evidence.status_code == 200, source_evidence.text
    assert source_evidence.json()["source_count"] == 2, source_evidence.json()
    assert {x["source"] for x in source_evidence.json()["sources"]} == {"ThreatFox", "URLhaus"}
    assert source_evidence.json()["provenance_complete"] is True
    surface_assets = client.get("/api/surface/assets?organization=CI%20Org")
    assert surface_assets.status_code == 200 and surface_assets.json()["count"] == 1
    surface_asset_id = surface_assets.json()["items"][0]["id"]
    surface_detail = client.get(f"/api/surface/assets/{surface_asset_id}")
    assert surface_detail.status_code == 200 and surface_detail.json()["asset"]["asset_value"] == "example.org"
    assert surface_detail.json()["observations"][0]["type"] == "rdap_domain_registration"
    assert surface_detail.json()["assessment"]["risk_band"] == "high"
    assert surface_detail.json()["assessment"]["risk_score"] == 78.0
    assert client.get("/api/surface/assets/" + str(surface_asset_id) + "/assessment").json()["confidence"] == 85
    prioritized = client.get("/api/surface/prioritization?risk_band=high")
    assert prioritized.status_code == 200 and prioritized.json()["count"] == 1
    assert prioritized.json()["items"][0]["asset"]["asset_value"] == "example.org"
    surface_profile = client.get("/api/surface/organizations/CI%20Org")
    assert surface_profile.status_code == 200 and surface_profile.json()["asset_count"] == 1
    surface_timeline = client.get("/api/surface/timeline?organization=CI%20Org")
    assert surface_timeline.status_code == 200 and surface_timeline.json()["count"] == 1

    # Add a temporary exact IOC match only for the response-case integration flow.
    with SessionLocal() as db:
        db.add(models.IOC(
            ioc_value="example.org", ioc_type="domain", source_name="CI response feed",
            threat_type="testing", confidence=95, reputation_score=96, confidence_score=95,
            first_seen=now, last_seen=now, reference="https://example.invalid/response-ioc"))
        db.commit()

    # Phase 17: create an auditable response case from Phase 16 evidence and exercise approval gates.
    denied_response_case = client.post(
        f"/api/response-cases/from-asset/{surface_asset_id}", json={"title": "Denied response case"})
    assert denied_response_case.status_code == 403, denied_response_case.text
    created_response_case = client.post(
        f"/api/response-cases/from-asset/{surface_asset_id}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret", "X-Response-Actor": "CI Analyst"},
        json={"title": "CI response case", "owner": "CI SecOps"})
    assert created_response_case.status_code == 201, created_response_case.text
    response_case = created_response_case.json()
    assert response_case["status"] == "open"
    assert response_case["priority"] == "critical"
    assert any(item["action_key"] == "validate-ioc-overlap" for item in response_case["actions"])
    remediation = next(item for item in response_case["actions"] if item["action_key"] == "prepare-containment-review")
    assert remediation["requires_approval"] is True and remediation["approval_status"] == "pending"
    case_id = response_case["id"]
    validation_action = next(item for item in response_case["actions"] if item["action_key"] == "validate-ioc-overlap")
    completed_validation = client.patch(
        f"/api/response-cases/{case_id}/actions/{validation_action['id']}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"status": "completed", "result_note": "Indicator and source context reviewed."})
    assert completed_validation.status_code == 200, completed_validation.text
    ineligible_verification = client.post(
        f"/api/response-cases/{case_id}/actions/{validation_action['id']}/verify",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"verification_status": "verified", "note": "The investigation note is not a remediation outcome."})
    assert ineligible_verification.status_code == 409, ineligible_verification.text
    blocked_action = client.patch(
        f"/api/response-cases/{case_id}/actions/{remediation['id']}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"status": "in_progress"})
    assert blocked_action.status_code == 409, blocked_action.text
    verify_uncompleted = client.post(
        f"/api/response-cases/{case_id}/actions/{remediation['id']}/verify",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"verification_status": "verified", "note": "Attempt before completion."})
    assert verify_uncompleted.status_code == 409, verify_uncompleted.text
    missing_resolution_note = client.patch(
        f"/api/response-cases/{case_id}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"status": "closed"})
    assert missing_resolution_note.status_code == 422, missing_resolution_note.text
    triaged = client.patch(
        f"/api/response-cases/{case_id}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret", "X-Response-Actor": "CI Analyst"},
        json={"status": "triaged", "note": "Evidence reviewed by integration test."})
    assert triaged.status_code == 200 and triaged.json()["status"] == "triaged", triaged.text
    approved = client.patch(
        f"/api/response-cases/{case_id}/actions/{remediation['id']}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret", "X-Response-Actor": "Change Approver"},
        json={"approval_status": "approved", "note": "Synthetic approval for PostgreSQL integration test."})
    assert approved.status_code == 200, approved.text
    started = client.patch(
        f"/api/response-cases/{case_id}/actions/{remediation['id']}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"status": "in_progress", "result_note": "Approved change preparation started."})
    assert started.status_code == 200, started.text
    finished = client.patch(
        f"/api/response-cases/{case_id}/actions/{remediation['id']}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"status": "completed", "result_note": "Synthetic completion recorded."})
    assert finished.status_code == 200, finished.text
    verified = client.post(
        f"/api/response-cases/{case_id}/actions/{remediation['id']}/verify",
        headers={"X-Response-Cases-Token": "ci-response-case-secret", "X-Response-Actor": "CI Verifier"},
        json={"verification_status": "verified", "note": "Synthetic retest confirms the control now blocks the indicator."})
    assert verified.status_code == 200, verified.text
    verified_action = next(item for item in verified.json()["actions"] if item["id"] == remediation["id"])
    assert verified_action["verification_status"] == "verified"
    assert verified_action["verified_by"] == "CI Verifier"
    note = client.post(
        f"/api/response-cases/{case_id}/activities",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"note": "Integration test activity entry."})
    assert note.status_code == 201, note.text
    case_detail = client.get(f"/api/response-cases/{case_id}")
    assert case_detail.status_code == 200, case_detail.text
    assert any(item["activity_type"] == "action_approval_changed" for item in case_detail.json()["activity"])
    assert any(item["activity_type"] == "action_outcome_verified" for item in case_detail.json()["activity"])
    assert any(item["note"] == "Integration test activity entry." for item in case_detail.json()["activity"])
    cases_summary = client.get("/api/response-cases/summary").json()
    assert cases_summary["total_cases"] == 1 and cases_summary["by_priority"]["critical"] == 1
    closed = client.patch(
        f"/api/response-cases/{case_id}",
        headers={"X-Response-Cases-Token": "ci-response-case-secret"},
        json={"status": "closed", "note": "Synthetic case closed after integration coverage."})
    assert closed.status_code == 200 and closed.json()["status"] == "closed", closed.text
    with SessionLocal() as db:
        response_ioc = db.scalar(select(models.IOC).where(models.IOC.ioc_value == "example.org"))
        assert response_ioc is not None
        db.delete(response_ioc)
        db.commit()
    quality_report = client.get("/api/intelligence/data-quality")
    assert quality_report.status_code == 200, quality_report.text
    assert quality_report.json()["ioc_scoring"]["scored"] >= 0
    source_reliability = client.get("/api/intelligence/source-reliability?window_days=30")
    assert source_reliability.status_code == 200, source_reliability.text
    assert source_reliability.json()["window_days"] == 30
    assert isinstance(source_reliability.json()["sources"], list)
    ci_source = next(item for item in source_reliability.json()["sources"] if item["source"] == "CI feed")
    assert ci_source["runs"] == 2, ci_source
    assert ci_source["success_rate_percent"] == 50.0, ci_source
    review = client.get("/api/intelligence/iocs/quality-review")
    assert review.status_code == 200, review.text
    assert review.json()["returned"] >= 2, review.json()
    assert review.json()["warning"].startswith("No IOC is suppressed")
    assert all(item["disposition"] == "human_review_required" for item in review.json()["items"])

    # Exercise Sprint D correlation quality API with a persisted IOC-to-event link.
    with SessionLocal() as db:
        quality_event = models.Event(
            source_key="ci-correlation-quality-event", source_name="CI quality feed",
            category="news", title="CI correlation quality evidence", summary="Synthetic integration evidence.",
            url="https://example.invalid/correlation-quality", severity="info", confidence="high",
            published_at=now,
        )
        db.add(quality_event)
        gap_event = models.Event(
            source_key="ci-evidence-gap-vulnerability", source_name="CISA KEV | CI gap feed",
            category="vulnerability", title="CI uncorrelated high-risk vulnerability CVE-2026-99999", external_id="CVE-2026-99999",
            summary="Synthetic vulnerability record for evidence-gap prioritization.",
            url="https://example.invalid/evidence-gap", severity="critical", confidence="high",
            cvss_score=9.8, cvss_severity="critical", epss_score=0.8, epss_percentile=0.95,
            nvd_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", nvd_cvss_version="3.1",
            nvd_cwe_ids='["CWE-79"]', nvd_description="Synthetic NVD description for integration coverage.",
            nvd_status="Analyzed", nvd_published_at=now-timedelta(days=3), nvd_last_modified=now-timedelta(days=1),
            kev_date_added=now.date(), kev_due_date=(now+timedelta(days=21)).date(),
            kev_required_action="Apply vendor mitigations.", kev_ransomware_use="Unknown",
            enrichment_checked_at=now,
            published_at=now,
        )
        db.add(gap_event)
        db.flush()
        gap_event_id = gap_event.id  # Capture before commit expires the ORM instance.
        enriched_severity_event = models.Event(
            source_key="ci-soar-enriched-severity", source_name="CI severity feed",
            category="vulnerability", title="CI enriched severity SOAR test",
            summary="CVSS severity must be used even if source severity is unknown.",
            url="https://example.invalid/soar-severity", severity="unknown",
            cvss_severity="critical", cvss_score=9.8, confidence="high", published_at=now,
        )
        db.add(enriched_severity_event)
        db.add(models.IntelligenceCorrelation(
            correlation_key="ci-correlation-quality", ioc_id=fresh_id, event_id=quality_event.id,
            correlation_type="ci_test_link", confidence=85,
            evidence="A detailed integration-test explanation linking the IOC and event through an explicit recorded match.",
            created_at=now,
        ))
        db.commit()
    correlation_quality = client.get("/api/analysis/quality")
    assert correlation_quality.status_code == 200, correlation_quality.text
    assert correlation_quality.json()["raw_edges"] >= 1, correlation_quality.json()
    assert correlation_quality.json()["quality_summary"]["assessed_correlations"] >= 1, correlation_quality.json()
    assert any(item["type"] == "ci_test_link" for item in correlation_quality.json()["items"]), correlation_quality.json()
    enrichment_coverage = client.get("/api/advanced-intel/enrichment/coverage")
    assert enrichment_coverage.status_code == 200, enrichment_coverage.text
    assert enrichment_coverage.json()["unique_cves"] >= 1, enrichment_coverage.json()
    enrichment_profiles = client.get("/api/advanced-intel/enrichment/vulnerabilities?q=CVE-2026-99999")
    assert enrichment_profiles.status_code == 200, enrichment_profiles.text
    enrichment_item = next(item for item in enrichment_profiles.json()["items"] if item["cve"] == "CVE-2026-99999")
    assert enrichment_item["enrichment"]["status"] == "complete", enrichment_item
    assert enrichment_item["cvss_vector"].startswith("CVSS:3.1/"), enrichment_item
    assert enrichment_item["cwe_ids"] == ["CWE-79"], enrichment_item
    assert enrichment_item["kev"]["known_exploited"] is True, enrichment_item

    evidence_gaps = client.get("/api/analysis/gaps?limit=200")
    assert evidence_gaps.status_code == 200, evidence_gaps.text
    gap_item = next(item for item in evidence_gaps.json()["items"] if item["id"] == "event:" + str(gap_event_id))
    assert gap_item["gap_type"] == "context_only_relationships", gap_item
    assert gap_item["priority"]["score"] == 91.7, gap_item
    assert gap_item["priority"]["band"] == "urgent_review", gap_item

    # Exercise Sprint J/K/L read-only integrations and operational endpoints on PostgreSQL.
    assert client.get("/api/health/live").status_code == 200
    ready = client.get("/api/health/ready")
    assert ready.status_code == 200, ready.text
    diagnostics = client.get("/api/health/diagnostics")
    assert diagnostics.status_code == 200, diagnostics.text
    assert diagnostics.json()["inventory"]["events"] >= 1
    metrics = client.get("/api/health/metrics")
    assert metrics.status_code == 200 and "cyberpulse_events_total" in metrics.text

    integration_health = client.get("/api/integrations/health")
    assert integration_health.status_code == 200
    assert integration_health.json()["interfaces"]["soar"]["mode"] == "read_only_polling"
    siem_json = client.get("/api/integrations/siem/events?format=json&limit=10")
    assert siem_json.status_code == 200 and siem_json.json()["count"] >= 1
    siem_cef = client.get("/api/integrations/siem/events?format=cef&limit=10")
    assert siem_cef.status_code == 200 and siem_cef.text.startswith("CEF:0|")
    siem_leef = client.get("/api/integrations/siem/events?format=leef&limit=10")
    assert siem_leef.status_code == 200 and siem_leef.text.startswith("LEEF:2.0|CyberPulse|CTI|1.0|")
    siem_iocs = client.get("/api/integrations/siem/iocs?limit=10")
    assert siem_iocs.status_code == 200 and siem_iocs.json()["count"] >= 1
    soar_alerts = client.get("/api/integrations/soar/alerts?limit=10")
    assert soar_alerts.status_code == 200
    assert any(item["severity"] == "critical" and item["title"] == "CI enriched severity SOAR test" for item in soar_alerts.json()["items"])

    taxii_discovery = client.get("/taxii2/")
    assert taxii_discovery.status_code == 200
    assert taxii_discovery.headers["content-type"].startswith("application/taxii+json")
    assert taxii_discovery.json()["api_roots"]
    taxii_collections = client.get("/taxii2/api/collections/")
    assert taxii_collections.status_code == 200
    collection_id = taxii_collections.json()["collections"][0]["id"]
    taxii_objects = client.get(f"/taxii2/api/collections/{collection_id}/objects/?limit=20")
    assert taxii_objects.status_code == 200
    assert "objects" in taxii_objects.json() and "more" in taxii_objects.json()
    taxii_manifest = client.get(f"/taxii2/api/collections/{collection_id}/manifest/?limit=20")
    assert taxii_manifest.status_code == 200 and "objects" in taxii_manifest.json()

clean_engine = create_engine(clean_url, pool_pre_ping=True)
with clean_engine.connect() as connection:
    revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert revision == "20261231_0011", revision
    tables = set(inspect(connection).get_table_names())
    expected = {
        "events", "iocs", "attack_objects", "attack_relationships",
        "intelligence_correlations", "collector_runs", "collector_runtime_status",
        "campaign_lifecycle_states", "alert_deliveries", "alert_events",
        "alert_channel_deliveries", "strategic_risk_snapshots", "risk_delta_states",
        "early_warning_snapshots", "early_warning_entity_states", "ioc_source_observations",
        "watchlists", "watchlist_items", "watchlist_alerts",
        "external_surface_assets", "external_surface_observations", "external_surface_assessments",
        "external_surface_scope_targets", "org_intel_custom_organizations", "org_intel_custom_countries",
        "intelligence_graph_nodes", "intelligence_graph_edges", "intelligence_graph_snapshots",
        "response_cases", "response_case_actions", "response_case_activity", "risk_posture_snapshots",
    }
    assert expected <= tables, sorted(expected - tables)
    event_columns = {column["name"] for column in inspect(connection).get_columns("events")}
    enrichment_columns = {"nvd_cvss_vector", "nvd_cvss_version", "nvd_cwe_ids", "nvd_description",
        "nvd_status", "nvd_published_at", "nvd_last_modified", "kev_date_added", "kev_due_date",
        "kev_required_action", "kev_ransomware_use"}
    assert enrichment_columns <= event_columns, sorted(enrichment_columns - event_columns)

# Existing installation simulation: create the pre-migration ORM schema, remove
# representative later-added columns, and seed records in both old and shared
# alert tables. Upgrade must add columns and preserve all existing records.
import psycopg  # noqa: E402

with psycopg.connect(admin_url, autocommit=True) as admin:
    admin.execute(f'DROP DATABASE IF EXISTS "{legacy_database}" WITH (FORCE)')
    admin.execute(f'CREATE DATABASE "{legacy_database}"')

legacy_engine = create_engine(legacy_url, pool_pre_ping=True)
legacy_excluded_tables = {"watchlists", "watchlist_items", "watchlist_alerts", "external_surface_assets", "external_surface_observations", "external_surface_assessments", "response_cases", "response_case_actions", "response_case_activity", "risk_posture_snapshots"}
Base.metadata.create_all(bind=legacy_engine,
    tables=[table for table in Base.metadata.sorted_tables if table.name not in legacy_excluded_tables],
    checkfirst=True)
with legacy_engine.begin() as connection:
    connection.execute(text("DROP INDEX IF EXISTS ix_iocs_reputation_score"))
    connection.execute(text(
        "ALTER TABLE events DROP COLUMN cvss_score, DROP COLUMN cvss_severity, "
        "DROP COLUMN nvd_cvss_vector, DROP COLUMN nvd_cvss_version, DROP COLUMN nvd_cwe_ids, "
        "DROP COLUMN nvd_description, DROP COLUMN nvd_status, DROP COLUMN nvd_published_at, "
        "DROP COLUMN nvd_last_modified, DROP COLUMN kev_date_added, DROP COLUMN kev_due_date, "
        "DROP COLUMN kev_required_action, DROP COLUMN kev_ransomware_use, "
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
    connection.execute(text(
        "INSERT INTO iocs (ioc_value, ioc_type, source_name, threat_type, tags, first_seen, last_seen, created_at, updated_at) "
        "VALUES ('legacy-multi-source.example', 'domain', 'ThreatFox | URLhaus', 'malware', '[]', "
        "NOW() - INTERVAL '3 days', NOW() - INTERVAL '1 day', NOW(), NOW())"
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
    legacy_ioc_id = connection.execute(text(
        "SELECT id FROM iocs WHERE ioc_value='legacy-multi-source.example'"
    )).scalar_one()
    legacy_sources = set(connection.execute(text(
        "SELECT source_name FROM ioc_source_observations WHERE ioc_id=:ioc_id"
    ), {"ioc_id": legacy_ioc_id}).scalars().all())
    assert legacy_sources == {"ThreatFox", "URLhaus"}, legacy_sources
    event_columns = {column["name"] for column in inspect(connection).get_columns("events")}
    assert {"cvss_score", "cvss_severity", "epss_score", "epss_percentile", "enrichment_checked_at"} <= event_columns
    assert {"nvd_cvss_vector", "nvd_cvss_version", "nvd_cwe_ids", "nvd_description",
            "nvd_status", "nvd_published_at", "nvd_last_modified", "kev_date_added",
            "kev_due_date", "kev_required_action", "kev_ransomware_use"} <= event_columns
    legacy_tables = set(inspect(connection).get_table_names())
    assert {"watchlists", "watchlist_items", "watchlist_alerts",
            "external_surface_assets", "external_surface_observations",
            "external_surface_assessments", "response_cases",
            "response_case_actions", "response_case_activity", "risk_posture_snapshots"} <= legacy_tables
    response_action_columns = {column["name"] for column in inspect(connection).get_columns("response_case_actions")}
    assert {"verification_status", "verified_at", "verified_by", "verification_note"} <= response_action_columns
    alert_columns = {column["name"] for column in inspect(connection).get_columns("alert_events")}
    assert {"correlation_key", "priority_score", "priority_band", "priority_reasons",
            "occurrences", "first_seen_at", "last_seen_at", "updated_at"} <= alert_columns
legacy_engine.dispose()

# Collector must consume the migrated schema, not create/alter tables itself.
os.environ["DATABASE_URL"] = clean_url
import main as collector_main  # noqa: E402

collector_main.initialize_database()
watchlist_matches = collector_main.evaluate_watchlists(collector_main.engine, collector_main.assess_alert_priority)
assert watchlist_matches >= 1, watchlist_matches
exposure_assessments = collector_main.assess_external_exposure(collector_main.engine)
assert exposure_assessments >= 1, exposure_assessments
with collector_main.Session() as session:
    assert session.query(collector_main.ExternalSurfaceAssessment).count() >= 1
    assessed_asset = session.query(collector_main.ExternalSurfaceAsset).filter_by(asset_value="example.org").one()
    assert assessed_asset.risk_score == 0.0
    assessed_asset_id = assessed_asset.id
    assert session.execute(text("SELECT COUNT(*) FROM watchlist_alerts")).scalar_one() >= 1
    assert session.query(collector_main.AlertEvent).filter_by(category="watchlist_match").count() >= 1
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
    collector_main.upsert_ioc(session, "198.51.100.77", "CI Feed A", "ip",
        "malware", "TestFamily", 80, now - timedelta(days=1), now,
        "https://example.invalid/feed-a", ["ci"], "ci-runner")
    collector_main.upsert_ioc(session, "198.51.100.77", "CI Feed B", "ip",
        "malware", "TestFamily", 70, now - timedelta(days=2), now,
        "https://example.invalid/feed-b", ["ci-second"], "ci-runner")
    session.commit()
    observed_ioc = session.query(collector_main.IOC).filter_by(ioc_value="198.51.100.77").one()
    observations = session.query(collector_main.IOCSourceObservation).filter_by(ioc_id=observed_ioc.id).all()
    assert {row.source_name for row in observations} == {"CI Feed A", "CI Feed B"}
    assert len(observations) == 2
    collector_main.update_ioc_reputation()
    session.refresh(observed_ioc)
    assert observed_ioc.source_count == 2
    evidence = __import__("json").loads(observed_ioc.scoring_evidence)
    assert evidence["source_count_basis"] == "distinct_persisted_source_observations"
    assert len(evidence["source_observations"]) == 2

# Continuous posture snapshots are recorded by the collector, both globally and by organization.
posture_scope_count = collector_main.capture_risk_posture_snapshots()
assert posture_scope_count >= 2, posture_scope_count
with collector_main.Session() as session:
    global_posture = session.query(collector_main.RiskPostureSnapshot).filter_by(scope_key="*").order_by(
        collector_main.RiskPostureSnapshot.captured_at.desc()).first()
    org_posture = session.query(collector_main.RiskPostureSnapshot).filter_by(scope_key="CI Org").order_by(
        collector_main.RiskPostureSnapshot.captured_at.desc()).first()
    assert global_posture is not None and global_posture.assessed_asset_count >= 1
    assert global_posture.exposure_risk_score == 0.0
    assert org_posture is not None and org_posture.asset_count == 1
    assert global_posture.verified_actions >= 1
    assert global_posture.awaiting_verification >= 0

with TestClient(app) as posture_client:
    posture_summary = posture_client.get("/api/risk-posture/summary")
    assert posture_summary.status_code == 200, posture_summary.text
    latest_posture = posture_summary.json()["latest"]
    assert latest_posture["assessed_asset_count"] >= 1
    assert latest_posture["verified_actions"] >= 1
    posture_history = posture_client.get("/api/risk-posture/history?organization=CI%20Org&limit=5")
    assert posture_history.status_code == 200, posture_history.text
    assert posture_history.json()["count"] >= 1
    asset_history = posture_client.get(f"/api/risk-posture/assets/{assessed_asset_id}")
    assert asset_history.status_code == 200, asset_history.text
    assert asset_history.json()["history"][-1]["risk_score"] == 0.0

clean_engine.dispose()
print("PostgreSQL migration and collector smoke tests passed (fresh + legacy schemas).")
