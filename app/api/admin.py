"""Admin-only security audit viewer (strict RBAC). Events are redacted again on read as defence in depth."""
import json

from fastapi import APIRouter, Depends, Query

from app.api.deps import require_role
from app.core.logging_utils import redact
from app.db import database as db
from app.models.schemas import AuditEvent, AuditLogResponse

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/audit-logs", response_model=AuditLogResponse)
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    _admin=Depends(require_role("admin")),
):
    rows = db.list_audit(limit)
    events = [
        AuditEvent(
            id=r["id"],
            ts=r["ts"],
            event=r["event"],
            outcome=r["outcome"],
            user_id=r["user_id"],
            ip=r["ip"],
            details=redact(json.loads(r["details"])),
        )
        for r in rows
    ]
    return AuditLogResponse(events=events)
