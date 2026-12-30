from secure_logging import redact_error


def test_redacts_configured_secrets_and_telegram_path_tokens():
    value = "POST https://api.telegram.org/bot123456:secret-token/sendMessage failed"
    result = redact_error(value, ["123456:secret-token"])
    assert "secret-token" not in result
    assert "[REDACTED]" in result


def test_redacts_url_userinfo_and_sensitive_query_parameters():
    value = "GET https://user:pass@example.test/feed?api_key=feed-secret&mode=recent failed"
    result = redact_error(value, ["feed-secret", "pass"])
    assert "user:pass" not in result
    assert "feed-secret" not in result
    assert "mode=recent" in result


def test_redaction_respects_output_limit():
    assert len(redact_error("x" * 100, limit=20)) == 20


def test_redacts_prefixed_and_hyphenated_credential_query_parameters():
    value = (
        "https://feed.example/rss?client_secret=one"
        "&x-api-key=two&access-token=three&mode=recent"
    )
    result = redact_error(value)

    assert "client_secret=one" not in result
    assert "x-api-key=two" not in result
    assert "access-token=three" not in result
    assert "mode=recent" in result
    assert result.count("[REDACTED]") == 3
