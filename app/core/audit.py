"""Single entry point for security audit events: redacted, written to the JSON log and to the audit table."""
from app.core.logging_utils import audit_logger, redact
from app.db import database as db


def audit(event: str, *, outcome: str, user_id: int | None = None, ip: str | None = None, **details) -> None:
    safe_details = redact(details)
    audit_logger.info(
        "security_event",
        extra={"audit": {"event": event, "outcome": outcome, "user_id": user_id, "ip": ip, "details": safe_details}},
    )
    db.record_audit(event=event, outcome=outcome, user_id=user_id, ip=ip, details=safe_details)
