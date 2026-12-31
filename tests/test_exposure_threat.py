from app.exposure_threat import correlate_asset


def asset(**overrides):
    value = {
        "id": 7, "organization": "Example Org", "asset_type": "service",
        "asset_value": "portal.example.com:443", "root_domain": "example.com",
        "source_name": "Shodan passive host dataset", "source_url": "https://source.example/asset/7",
        "last_seen": "2026-12-31T08:00:00Z", "status": "active",
        "confidence": 90, "risk_score": 72, "metadata_json": (
            '{"hostnames":["portal.example.com"],"vulnerabilities":["CVE-2026-12345"]}'
        ),
    }
    value.update(overrides)
    return value


def test_exact_cve_and_ioc_match_produce_explainable_links():
    vulnerabilities = {
        "CVE-2026-12345": {
            "id": 12, "title": "Example vulnerability", "source_name": "CISA KEV",
            "url": "https://example.test/cve", "cvss_score": 9.8, "epss_score": 0.91,
            "kev_date_added": "2026-12-20", "category": "vulnerability",
        }
    }
    ioc = {
        "id": 33, "ioc_value": "portal.example.com", "ioc_type": "domain",
        "source_name": "Threat feed", "reference": "https://example.test/ioc",
        "confidence": 85, "confidence_score": 88, "reputation_score": 96,
        "threat_type": "malware", "malware": "Example RAT", "last_seen": None,
    }
    report = correlate_asset(asset(), vulnerabilities, {"portal.example.com": ioc}, {})
    assert report["priority"] == "critical"
    assert report["matched_cve_count"] == 1
    assert report["matched_ioc_count"] == 1
    assert {item["match_type"] for item in report["links"]} == {"exact_cve", "exact_ioc"}
    assert report["links"][0]["source_name"] == "CISA KEV"


def test_no_fuzzy_indicator_or_cve_matching_is_performed():
    ioc = {
        "id": 33, "ioc_value": "evil-example.com", "ioc_type": "domain",
        "source_name": "Feed", "reference": None, "confidence": 80,
        "confidence_score": 80, "reputation_score": 99,
        "threat_type": "malware", "malware": None, "last_seen": None,
    }
    report = correlate_asset(
        asset(metadata_json='{"vulnerabilities":["CVE-2026-12345"]}'),
        {}, {"evil-example.com": ioc}, {},
    )
    assert report["link_count"] == 0
    assert report["priority"] == "none"


def test_explicit_actor_relationship_is_context_only_and_keeps_provenance():
    ioc = {
        "id": 33, "ioc_value": "portal.example.com", "ioc_type": "domain",
        "source_name": "Feed", "reference": None, "confidence": 80,
        "confidence_score": 80, "reputation_score": 30,
        "threat_type": "unknown", "malware": None, "last_seen": None,
    }
    relations = {
        33: [{
            "id": 55, "confidence": 72, "correlation_type": "actor_telemetry",
            "evidence": "Stored actor telemetry reference",
            "attack": {
                "stix_id": "intrusion-set--example", "object_type": "intrusion-set",
                "name": "Example Actor", "url": "https://attack.mitre.org/groups/G0000/",
                "revoked": False, "deprecated": False,
            },
            "event": None,
        }]
    }
    report = correlate_asset(asset(metadata_json="{}"), {}, {"portal.example.com": ioc}, relations)
    actor_link = next(item for item in report["links"] if item["match_type"] == "actor_campaign")
    assert report["priority"] == "moderate"
    assert actor_link["confidence"] == 72
    assert actor_link["evidence"] == "Stored actor telemetry reference"
    assert "not proof" in actor_link["interpretation"]


def test_service_host_is_matched_exactly_and_revoked_actor_is_ignored():
    ioc = {
        "id": 33, "ioc_value": "portal.example.com", "ioc_type": "domain",
        "source_name": "Feed", "reference": None, "confidence": 80,
        "confidence_score": 80, "reputation_score": 20,
        "threat_type": "unknown", "malware": None, "last_seen": None,
    }
    relations = {
        33: [{
            "id": 55, "confidence": 90, "correlation_type": "actor_telemetry",
            "evidence": "Revoked relationship",
            "attack": {
                "stix_id": "intrusion-set--revoked", "object_type": "intrusion-set",
                "name": "Revoked Actor", "url": None, "revoked": True, "deprecated": False,
            },
            "event": None,
        }]
    }
    report = correlate_asset(asset(metadata_json="{}"), {}, {"portal.example.com": ioc}, relations)
    assert report["matched_ioc_count"] == 1
    assert report["context_link_count"] == 0
    assert all(link["entity_id"] != "intrusion-set--revoked" for link in report["links"])
