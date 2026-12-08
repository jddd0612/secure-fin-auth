"""Security regression suite for the auth module (Q4 evidence). Run from project root: python -m pytest -v tests"""
import base64
import hashlib
import hmac
import json

import jwt
import pyotp

from app.core.config import get_settings

PWD = "correct-horse-battery-42"


def _enrol(client, username):
    """Register, log in, enrol TOTP and finish the session. Returns (user_id, pre_auth_token, totp)."""
    reg = client.post("/api/auth/register", json={"username": username, "password": PWD})
    assert reg.status_code == 201, reg.text
    login = client.post("/api/auth/login", json={"username": username, "password": PWD})
    assert login.status_code == 200 and login.json()["status"] == "mfa_setup_required"
    pre_token = login.json()["mfa_token"]
    setup = client.post("/api/auth/mfa/setup", json={"mfa_token": pre_token})
    assert setup.status_code == 200
    totp = pyotp.TOTP(setup.json()["secret"])
    verify = client.post("/api/auth/mfa/verify", json={"mfa_token": pre_token, "code": totp.now()})
    assert verify.status_code == 200, verify.text
    return reg.json()["user_id"], pre_token, totp


# ---- injection, validation, enumeration ----

def test_injection_and_mass_assignment_rejected(client):
    r = client.post("/api/auth/login", json={"username": "' OR 1=1 --", "password": "x"})
    assert r.status_code == 422
    assert "OR 1=1" not in r.text  # input is never echoed back
    r = client.post("/api/auth/register", json={"username": "eve_mass", "password": PWD, "role": "admin"})
    assert r.status_code == 422  # extra fields rejected


def test_generic_login_error_and_security_headers(client):
    client.post("/api/auth/register", json={"username": "bob_generic", "password": PWD})
    wrong = client.post("/api/auth/login", json={"username": "bob_generic", "password": "not-the-password"})
    unknown = client.post("/api/auth/login", json={"username": "ghost_user", "password": "not-the-password"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Invalid credentials"}
    assert wrong.headers["X-Content-Type-Options"] == "nosniff"
    assert "Strict-Transport-Security" in wrong.headers


# ---- session lifecycle ----

def test_full_session_and_refresh_reuse_detection(client):
    user_id, _, _ = _enrol(client, "alice_life")
    assert client.get(f"/api/users/{user_id}/profile").status_code == 200

    old_refresh = client.cookies.get("refresh_token")
    assert client.post("/api/auth/refresh").status_code == 200
    new_refresh = client.cookies.get("refresh_token")
    assert new_refresh and new_refresh != old_refresh

    # Replaying the rotated-out token must be rejected and revoke the whole family.
    replay = client.post("/api/auth/refresh", headers={"Cookie": f"refresh_token={old_refresh}"})
    assert replay.status_code == 401
    successor = client.post("/api/auth/refresh", headers={"Cookie": f"refresh_token={new_refresh}"})
    assert successor.status_code == 401


def test_logout_blocklists_access_token(client):
    user_id, _, _ = _enrol(client, "carol_out")
    old_access = client.cookies.get("access_token")
    assert client.post("/api/auth/logout").status_code == 200
    replay = client.get(f"/api/users/{user_id}/profile", headers={"Cookie": f"access_token={old_access}"})
    assert replay.status_code == 401


def test_mfa_pre_auth_token_is_single_use(client):
    _, pre_token, _ = _enrol(client, "erin_mfa")
    replay = client.post("/api/auth/mfa/verify", json={"mfa_token": pre_token, "code": "000000"})
    assert replay.status_code == 401


# ---- authorisation ----

def test_idor_and_privilege_escalation_denied(client):
    user_id, _, _ = _enrol(client, "dave_idor")
    assert client.get(f"/api/users/{user_id}/profile").status_code == 200
    assert client.get("/api/users/999999/profile").status_code == 403  # another user's object
    assert client.get("/api/admin/audit-logs").status_code == 403      # customer hitting admin route


def test_forged_tokens_rejected(client):
    s = get_settings()
    claims = {"sub": "1", "scope": "access", "jti": "forged", "exp": 9999999999, "iat": 0, "nbf": 0,
              "iss": s.jwt_issuer, "aud": s.jwt_audience}
    none_token = jwt.encode(claims, key=None, algorithm="none")
    with open(s.jwt_public_key_path, "rb") as fh:
        public_pem = fh.read()

    # Hand-built HS256 token signed with the PUBLIC key as HMAC secret (classic key-confusion attack).
    # PyJWT itself refuses to sign this way, so the attacker's token is constructed manually.
    def _b64(obj) -> str:
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = _b64({"alg": "HS256", "typ": "JWT"})
    payload = _b64(claims)
    sig = hmac.new(public_pem, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    hs_token = f"{header}.{payload}.{_b64(sig)}"
    for forged in (none_token, hs_token):
        r = client.get("/api/users/1/profile", headers={"Cookie": f"access_token={forged}"})
        assert r.status_code == 401


# ---- brute force ----

def test_brute_force_triggers_429_and_lockout(client):
    client.post("/api/auth/register", json={"username": "frank_bf", "password": PWD})
    statuses = []
    for _ in range(6):
        r = client.post("/api/auth/login", json={"username": "frank_bf", "password": "wrong-guess-1234"})
        statuses.append(r.status_code)
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429
    locked = client.post("/api/auth/login", json={"username": "frank_bf", "password": PWD})
    assert locked.status_code == 429  # correct password refused while locked out
    assert "retry-after" in {k.lower() for k in locked.headers}


def test_mfa_brute_force_is_throttled(client):
    _, _, totp = _enrol(client, "gina_mfa")
    login = client.post("/api/auth/login", json={"username": "gina_mfa", "password": PWD}).json()
    assert login["status"] == "mfa_required"
    bad = "000000" if totp.now() != "000000" else "111111"
    statuses = [
        client.post("/api/auth/mfa/verify", json={"mfa_token": login["mfa_token"], "code": bad}).status_code
        for _ in range(6)
    ]
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429


# ---- attack-surface reduction (F-01 remediation verification) ----

def test_api_docs_disabled_by_default(client):
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/docs").status_code == 404
