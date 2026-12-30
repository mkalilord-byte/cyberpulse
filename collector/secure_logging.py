"""Redaction helpers for collector logs and persisted error details."""
import re

_SENSITIVE_QUERY_VALUE = re.compile(
    r"(?i)([?&](?:[a-z0-9_-]+[_-])?(?:token|api[_-]?key|key|secret|password|auth|signature|sig)(?:[_-][a-z0-9_-]+)?=)[^&\\s]+"
)
_URL_USERINFO = re.compile(r"(?i)(https?://)[^/@\s]+@")


def redact_error(message, secrets=(), limit=1000):
    """Remove configured credentials and common URL credential forms."""
    value = str(message)
    for secret in secrets or ():
        if secret:
            value = value.replace(str(secret), "[REDACTED]")
    value = _SENSITIVE_QUERY_VALUE.sub(r"\1[REDACTED]", value)
    value = _URL_USERINFO.sub(r"\1[REDACTED]@", value)
    return value[:max(1, int(limit))]
