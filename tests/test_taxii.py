import pytest
from fastapi import HTTPException

from app.taxii import filter_stix_objects, paginate, parse_taxii_timestamp


def sample_objects():
    return [
        {"type": "indicator", "id": "indicator--1", "created": "2026-12-01T00:00:00Z",
         "modified": "2026-12-02T00:00:00Z"},
        {"type": "malware", "id": "malware--2", "created": "2026-12-03T00:00:00Z",
         "modified": "2026-12-04T00:00:00Z"},
        {"type": "relationship", "id": "relationship--3", "created": "2026-12-05T00:00:00Z",
         "modified": "2026-12-06T00:00:00Z"},
    ]


def test_taxii_type_and_id_filters_are_combined():
    result = filter_stix_objects(sample_objects(), "indicator,malware", "malware--2")
    assert [item["id"] for item in result] == ["malware--2"]


def test_taxii_version_filter_matches_modified_timestamp():
    result = filter_stix_objects(sample_objects(), match_versions="2026-04-04T00:00:00Z")
    assert result == []
    result = filter_stix_objects(sample_objects(), match_versions="2026-12-04T00:00:00Z")
    assert [item["id"] for item in result] == ["malware--2"]


def test_taxii_added_after_uses_modified_timestamp():
    result = filter_stix_objects(sample_objects(), added_after="2026-12-04T00:00:00Z")
    assert [item["id"] for item in result] == ["relationship--3"]


def test_taxii_pagination_returns_continuation_token():
    first, more, token = paginate(sample_objects(), 2, None)
    second, more_after, token_after = paginate(sample_objects(), 2, token)
    assert [x["id"] for x in first] == ["indicator--1", "malware--2"]
    assert more is True
    assert token == "2"
    assert [x["id"] for x in second] == ["relationship--3"]
    assert more_after is False
    assert token_after is None


@pytest.mark.parametrize("value", ["not-a-date", "2026-99-99T00:00:00Z"])
def test_invalid_taxii_timestamp_is_rejected(value):
    with pytest.raises(HTTPException) as error:
        parse_taxii_timestamp(value)
    assert error.value.status_code == 400


@pytest.mark.parametrize("token", ["abc", "-1", "999"])
def test_invalid_taxii_pagination_token_is_rejected(token):
    with pytest.raises(HTTPException) as error:
        paginate(sample_objects(), 2, token)
    assert error.value.status_code == 400
