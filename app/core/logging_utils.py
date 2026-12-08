"""Structured JSON logging with a redaction filter. Secrets and direct identifiers never reach log output."""
import json
import logging
import re
import sys
from datetime import datetime, timezone

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43,}")  # opaque refresh tokens are 64 chars
_SENSITIVE_EXACT = {"code", "otp", "username", "email", "phone", "authorization", "cookie", "set-cookie"}
_SENSITIVE_SUBSTR = ("password", "token", "secret", "totp")
REDACTED = "[REDACTED]"


def _is_sensitive(key: str) -> bool:
    k = key.lower()
    return k in _SENSITIVE_EXACT or any(part in k for part in _SENSITIVE_SUBSTR)


def redact(value):
    """Recursively redact sensitive keys and token-shaped strings."""
    if isinstance(value, dict):
        return {k: (REDACTED if _is_sensitive(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        value = _JWT_RE.sub("[REDACTED_JWT]", value)
        return _LONG_TOKEN_RE.sub("[REDACTED_TOKEN]", value)
    return value


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        if hasattr(record, "audit"):
            record.audit = redact(record.audit)
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "audit"):
            payload.update(record.audit)
        return json.dumps(payload, default=str)


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactionFilter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)


audit_logger = logging.getLogger("security.audit")
