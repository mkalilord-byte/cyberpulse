from types import SimpleNamespace

from app.advanced_intel import campaign_assessment_status, exploit_evidence, explicit_technique_ids, malware_name_matches
from app.intelligence import risk_priority


def make_event(source_name):
    return SimpleNamespace(source_name=source_name)


def test_cisa_kev_is_known_exploitation():
    result = exploit_evidence([make_event("CISA KEV"), make_event("NVD")])

    assert result["status"] == "known_exploited"
    assert result["known_exploited"] is True
    assert result["public_exploit_reference"] is False


def test_exploit_db_is_public_reference_not_known_exploitation():
    result = exploit_evidence([make_event("Exploit-DB")])

    assert result["status"] == "public_exploit_reference"
    assert result["public_exploit_reference"] is True
    assert result["known_exploited"] is False
    assert "not exploitation in the wild" in result["interpretation"]


def test_missing_exploit_evidence_is_not_a_negative_finding():
    result = exploit_evidence([make_event("NVD")])

    assert result["status"] == "no_exploit_evidence"
    assert "not proof" in result["interpretation"]


def test_kev_takes_precedence_when_both_sources_exist():
    result = exploit_evidence([make_event("Exploit-DB"), make_event("CISA KEV")])

    assert result["status"] == "known_exploited"
    assert result["kev_records"] == 1
    assert result["exploit_references"] == 1


def test_malware_match_is_exact_case_insensitive_alias_match():
    assert malware_name_matches("lockbit", ["LockBit 3.0", "LockBit"])
    assert malware_name_matches("QakBot", ["Qbot", "QakBot"])
    assert not malware_name_matches("LockBit loader", ["LockBit"])
    assert not malware_name_matches("", ["LockBit"])


def test_public_exploit_reference_contributes_to_priority_with_explicit_coverage():
    event = SimpleNamespace(source_name="Exploit-DB", cvss_score=None, epss_score=None)
    result = risk_priority(event)

    assert result["score"] == 75.0
    assert result["coverage"] == 10
    assert result["public_exploit_reference"] is True


def test_attack_technique_extraction_requires_explicit_complete_identifier():
    assert explicit_technique_ids("Observed T1059 and T1059.001 in report") == ["T1059", "T1059.001"]
    assert explicit_technique_ids("T105 is truncated; XT1059 is embedded") == []
    assert explicit_technique_ids("No technique identifier present") == []


def test_campaign_assessment_distinguishes_telemetry_from_framework_context():
    event_link = SimpleNamespace(event_id=12, ioc_id=None)
    framework_relationship = SimpleNamespace(relationship_type="uses")

    assert campaign_assessment_status([event_link], [framework_relationship]) == "telemetry_linked"
    assert campaign_assessment_status([], [framework_relationship]) == "framework_context_only"
    assert campaign_assessment_status([], []) == "unassessed"


def test_priority_weights_normalize_all_available_signals_to_full_coverage():
    event = SimpleNamespace(
        source_name="CISA KEV + Exploit-DB",
        cvss_score=9.0,
        epss_score=0.9,
    )
    result = risk_priority(event)

    assert result["coverage"] == 100
    assert result["score"] == 90.0
