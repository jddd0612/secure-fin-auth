"""Authentication endpoints: register, password login, MFA enrolment and verification, refresh rotation, logout."""
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
from fastapi import APIRouter, Cookie, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from app.api.deps import client_ip
from app.core import security as sec
from app.core.audit import audit
from app.core.config import get_settings
from app.core.rate_limit import limiter
from app.db import database as db
from app.models.schemas import (
    LoginRequest,
    LoginResponse,
    MessageResponse,
    MfaSetupResponse,
    MfaTokenRequest,
    MfaVerifyRequest,
    RegisterRequest,
    RegisterResponse,
    SessionResponse,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

ACCESS_COOKIE = "access_token"
REFRESH_COOKIE = "refresh_token"
REFRESH_PATH = "/api/auth"


def _invalid_credentials() -> HTTPException:
    # One message for every credential failure, so responses do not reveal which accounts exist.
    return HTTPException(status_code=401, detail="Invalid credentials")


def _too_many(retry_after: int) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail="Too many attempts. Try again later.",
        headers={"Retry-After": str(max(retry_after, 1))},
    )


def _exp_iso(claims: dict) -> str:
    return db.utc_iso(datetime.fromtimestamp(claims["exp"], tz=timezone.utc))


def _set_session_cookies(response: Response, access: str, refresh: str) -> None:
    s = get_settings()
    response.set_cookie(
        ACCESS_COOKIE, access, max_age=s.access_token_ttl_s,
        httponly=True, secure=True, samesite="strict", path="/",
    )
    response.set_cookie(
        REFRESH_COOKIE, refresh, max_age=s.refresh_token_ttl_s,
        httponly=True, secure=True, samesite="strict", path=REFRESH_PATH,
    )


def _clear_session_cookies(response: Response) -> None:
    response.delete_cookie(ACCESS_COOKIE, path="/", httponly=True, secure=True, samesite="strict")
    response.delete_cookie(REFRESH_COOKIE, path=REFRESH_PATH, httponly=True, secure=True, samesite="strict")


def _issue_session(user, request: Request, response: Response, *, event="auth.session_issued", family_id=None):
    s = get_settings()
    access, _, _ = sec.issue_token(user["id"], "access", s.access_token_ttl_s)
    refresh = sec.new_refresh_token()
    family = family_id or uuid.uuid4().hex
    expires = datetime.now(timezone.utc) + timedelta(seconds=s.refresh_token_ttl_s)
    db.add_refresh_token(family, user["id"], sec.hash_token(refresh), db.utc_iso(expires))
    _set_session_cookies(response, access, refresh)
    audit(event, outcome="success", user_id=user["id"], ip=client_ip(request), family_id=family)
    return SessionResponse(status="authenticated", expires_in=s.access_token_ttl_s)


def _load_pre_auth(token: str, allowed_scopes: set[str]) -> dict:
    try:
        claims = sec.decode_token(token, allowed_scopes)
    except jwt.PyJWTError:
        raise _invalid_credentials() from None
    if db.is_jti_blocklisted(claims["jti"]):
        raise _invalid_credentials()
    return claims


def _refresh_rejected() -> JSONResponse:
    response = JSONResponse(status_code=401, content={"detail": "Invalid credentials"})
    _clear_session_cookies(response)
    return response


@router.post("/register", status_code=201, response_model=RegisterResponse)
def register(body: RegisterRequest, request: Request):
    ip = client_ip(request)
    ok, retry = limiter.allow(f"register-ip:{ip}", 10, 3600)
    if not ok:
        raise _too_many(retry)
    problem = sec.check_password_policy(body.password, body.username)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    try:
        user_id = db.create_user(body.username, sec.hash_password(body.password))
    except db.DuplicateUser:
        audit("auth.register_duplicate", outcome="denied", ip=ip)
        raise HTTPException(status_code=409, detail="Username unavailable") from None
    audit("auth.register", outcome="success", user_id=user_id, ip=ip)
    return RegisterResponse(user_id=user_id, message="Account created. Sign in to enrol MFA.")


@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request):
    s = get_settings()
    ip = client_ip(request)
    acct_key = f"login-acct:{body.username.lower()}"
    ok_ip, retry_ip = limiter.allow(f"login-ip:{ip}", s.login_ip_limit, 60)
    ok_acct, retry_acct = limiter.allow(acct_key, s.login_account_limit, 900)
    if not (ok_ip and ok_acct):
        audit("auth.login_throttled", outcome="denied", ip=ip)
        raise _too_many(max(retry_ip, retry_acct))

    user = db.get_user_by_username(body.username)
    if user is None or not user["is_active"]:
        sec.burn_password_time(body.password)
        audit("auth.login_failed", outcome="failure", ip=ip, reason="unknown_or_inactive")
        raise _invalid_credentials()
    if not sec.verify_password(user["password_hash"], body.password):
        audit("auth.login_failed", outcome="failure", user_id=user["id"], ip=ip, reason="bad_password")
        raise _invalid_credentials()

    limiter.reset(acct_key)
    if sec.password_needs_rehash(user["password_hash"]):
        db.update_password_hash(user["id"], sec.hash_password(body.password))
    audit("auth.password_verified", outcome="success", user_id=user["id"], ip=ip)

    if user["mfa_enabled"]:
        token, _, _ = sec.issue_token(user["id"], "mfa:verify", s.mfa_token_ttl_s)
        return LoginResponse(status="mfa_required", mfa_token=token)
    token, _, _ = sec.issue_token(user["id"], "mfa:setup", s.mfa_token_ttl_s)
    return LoginResponse(status="mfa_setup_required", mfa_token=token)


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def mfa_setup(body: MfaTokenRequest, request: Request):
    claims = _load_pre_auth(body.mfa_token, {"mfa:setup"})
    user = db.get_user_by_id(int(claims["sub"]))
    if user is None or not user["is_active"] or user["mfa_enabled"]:
        raise _invalid_credentials()
    secret = pyotp.random_base32()
    db.set_totp_secret(user["id"], sec.encrypt_totp_secret(secret))
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name="SecureFin")
    audit("auth.mfa_setup_started", outcome="success", user_id=user["id"], ip=client_ip(request))
    return MfaSetupResponse(otpauth_uri=uri, secret=secret)


@router.post("/mfa/verify", response_model=SessionResponse)
def mfa_verify(body: MfaVerifyRequest, request: Request, response: Response):
    s = get_settings()
    ip = client_ip(request)
    claims = _load_pre_auth(body.mfa_token, {"mfa:setup", "mfa:verify"})
    user = db.get_user_by_id(int(claims["sub"]))
    if user is None or not user["is_active"]:
        raise _invalid_credentials()

    user_key = f"mfa-user:{user['id']}"
    ok_ip, retry_ip = limiter.allow(f"mfa-ip:{ip}", 20, 60)
    ok_user, retry_user = limiter.allow(user_key, s.mfa_attempt_limit, 900)
    if not (ok_ip and ok_user):
        audit("auth.mfa_throttled", outcome="denied", user_id=user["id"], ip=ip)
        raise _too_many(max(retry_ip, retry_user))

    enrolling = claims["scope"] == "mfa:setup"
    # Setup tokens are valid only before enrolment; verify tokens only after it.
    if enrolling == bool(user["mfa_enabled"]) or not user["totp_secret_enc"]:
        raise _invalid_credentials()

    secret = sec.decrypt_totp_secret(user["totp_secret_enc"])
    step = sec.verify_totp(secret, body.code, user["totp_last_step"])
    if step is None:
        audit("auth.mfa_failed", outcome="failure", user_id=user["id"], ip=ip)
        raise HTTPException(status_code=401, detail="Invalid verification code")

    applied = db.enable_mfa(user["id"], step) if enrolling else db.advance_totp_step(user["id"], step)
    if not applied:
        audit("auth.mfa_replay", outcome="denied", user_id=user["id"], ip=ip)
        raise HTTPException(status_code=401, detail="Invalid verification code")

    db.blocklist_jti(claims["jti"], _exp_iso(claims))  # pre-auth token is single-use
    limiter.reset(user_key)
    return _issue_session(user, request, response)


@router.post("/refresh", response_model=SessionResponse)
def refresh(request: Request, response: Response, refresh_token: str | None = Cookie(default=None)):
    ip = client_ip(request)
    ok, retry = limiter.allow(f"refresh-ip:{ip}", 30, 60)
    if not ok:
        raise _too_many(retry)
    if not refresh_token:
        return _refresh_rejected()

    row = db.get_refresh_token(sec.hash_token(refresh_token))
    if row is None:
        audit("auth.refresh_unknown", outcome="failure", ip=ip)
        return _refresh_rejected()
    if row["used"] or row["revoked"]:
        # A rotated-out or revoked token was presented again: assume theft and revoke the whole family.
        db.revoke_family(row["family_id"])
        audit("auth.refresh_reuse_detected", outcome="denied", user_id=row["user_id"], ip=ip, family_id=row["family_id"])
        return _refresh_rejected()
    if db.parse_iso(row["expires_at"]) <= datetime.now(timezone.utc):
        audit("auth.refresh_expired", outcome="failure", user_id=row["user_id"], ip=ip)
        return _refresh_rejected()
    if not db.mark_refresh_used(row["id"]):
        # Lost a concurrent race for the same token: treat as reuse.
        db.revoke_family(row["family_id"])
        audit("auth.refresh_reuse_detected", outcome="denied", user_id=row["user_id"], ip=ip, family_id=row["family_id"])
        return _refresh_rejected()

    user = db.get_user_by_id(row["user_id"])
    if user is None or not user["is_active"]:
        db.revoke_family(row["family_id"])
        return _refresh_rejected()
    return _issue_session(user, request, response, event="auth.refresh_rotated", family_id=row["family_id"])


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    response: Response,
    access_token: str | None = Cookie(default=None),
    refresh_token: str | None = Cookie(default=None),
):
    ip = client_ip(request)
    user_id = None
    if access_token:
        try:
            claims = sec.decode_token(access_token, {"access"})
        except jwt.PyJWTError:
            claims = None
        if claims:
            db.blocklist_jti(claims["jti"], _exp_iso(claims))
            user_id = int(claims["sub"])
    if refresh_token:
        row = db.get_refresh_token(sec.hash_token(refresh_token))
        if row is not None:
            db.revoke_family(row["family_id"])
    _clear_session_cookies(response)
    audit("auth.logout", outcome="success", user_id=user_id, ip=ip)
    return MessageResponse(message="Logged out")
