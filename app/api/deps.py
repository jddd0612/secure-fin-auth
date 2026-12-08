"""Authentication and authorisation dependencies: cookie-based identity, blocklist check, RBAC."""
import jwt
from fastapi import Cookie, Depends, HTTPException, Request

from app.core import security as sec
from app.core.audit import audit
from app.db import database as db


def client_ip(request: Request) -> str:
    # Only the direct peer address is trusted. Do not read X-Forwarded-For without a configured proxy.
    return request.client.host if request.client else "unknown"


def _unauthorized() -> HTTPException:
    return HTTPException(status_code=401, detail="Not authenticated")


def get_current_user(access_token: str | None = Cookie(default=None)):
    if not access_token:
        raise _unauthorized()
    try:
        claims = sec.decode_token(access_token, {"access"})
    except jwt.PyJWTError:
        raise _unauthorized() from None
    if db.is_jti_blocklisted(claims["jti"]):
        raise _unauthorized()
    user = db.get_user_by_id(int(claims["sub"]))
    if user is None or not user["is_active"]:
        raise _unauthorized()
    return user


def require_role(role: str):
    def _checker(request: Request, user=Depends(get_current_user)):
        if user["role"] != role:
            audit("authz.role_denied", outcome="denied", user_id=user["id"], ip=client_ip(request), required_role=role)
            raise HTTPException(status_code=403, detail="Forbidden")
        return user

    return _checker
