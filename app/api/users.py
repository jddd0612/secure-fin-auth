"""Profile endpoint with object-level authorisation (prevents IDOR / BOLA)."""
from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.deps import client_ip, get_current_user
from app.core.audit import audit
from app.db import database as db
from app.models.schemas import ProfileResponse

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("/{user_id}/profile", response_model=ProfileResponse)
def get_profile(user_id: int, request: Request, current=Depends(get_current_user)):
    is_owner = current["id"] == user_id
    if not (is_owner or current["role"] == "admin"):
        # Same response whether or not the target exists, so IDs cannot be probed.
        audit("authz.idor_denied", outcome="denied", user_id=current["id"], ip=client_ip(request), target_user_id=user_id)
        raise HTTPException(status_code=403, detail="Forbidden")
    target = db.get_user_by_id(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Not found")
    return ProfileResponse(
        id=target["id"],
        username=target["username"],
        role=target["role"],
        mfa_enabled=bool(target["mfa_enabled"]),
        created_at=target["created_at"],
    )
