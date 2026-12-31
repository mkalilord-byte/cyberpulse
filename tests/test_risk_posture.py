from app.risk_posture import compare_snapshots


def test_risk_posture_delta_uses_only_exact_shared_asset_ids():
    before = {"assets": {"1": {"risk_score": 80}, "2": {"risk_score": 60}}}
    after = {"assets": {"1": {"risk_score": 50}, "3": {"risk_score": 95}}}
    result = compare_snapshots(after, before)
    assert result["comparable"] is True
    assert result["matched_assets"] == 1
    assert result["risk_delta"] == -30.0
    assert result["direction"] == "decreased"
    assert result["added_assets"] == 1
    assert result["removed_assets"] == 1


def test_risk_posture_does_not_invent_zero_when_assets_are_not_shared():
    result = compare_snapshots(
        {"assets": {"new": {"risk_score": 0}}},
        {"assets": {"old": {"risk_score": 90}}},
    )
    assert result["comparable"] is False
    assert result["risk_delta"] is None
    assert result["direction"] == "not_comparable"


def test_unassessed_assets_are_excluded_from_comparable_risk_delta():
    result = compare_snapshots(
        {"assets": {"1": {"risk_score": None}, "2": {"risk_score": 30}}},
        {"assets": {"1": {"risk_score": 90}, "2": {"risk_score": 50}}},
    )
    assert result["comparable"] is True
    assert result["matched_assets"] == 1
    assert result["risk_delta"] == -20.0


def test_comparison_requires_numeric_scores_inside_valid_range():
    result = compare_snapshots(
        {"assets": {"1": {"risk_score": 140}}},
        {"assets": {"1": {"risk_score": 90}}},
    )
    assert result["comparable"] is False
    assert result["risk_delta"] is None
