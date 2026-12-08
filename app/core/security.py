"""Cryptographic primitives: Argon2id, password policy, RS256 JWTs, TOTP secret protection."""
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet

from app.core.config import get_settings

MIN_PASSWORD_LEN = 12    # NIST SP 800-63B: long passphrases are encouraged
MAX_PASSWORD_LEN = 128   # bounds Argon2 work (denial-of-service guard)
TOTP_STEP_S = 30
TOTP_WINDOW = 1          # accept previous, current and next 30-second step


@lru_cache
def _hasher() -> PasswordHasher:
    s = get_settings()
    return PasswordHasher(
        time_cost=s.argon2_time_cost,
        memory_cost=s.argon2_memory_cost_kib,
        parallelism=s.argon2_parallelism,
        hash_len=32,
        salt_len=16,
    )


def hash_password(password: str) -> str:
    return _hasher().hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher().verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(stored_hash: str) -> bool:
    return _hasher().check_needs_rehash(stored_hash)


@lru_cache
def _dummy_hash() -> str:
    return _hasher().hash(secrets.token_urlsafe(32))


def burn_password_time(password: str) -> None:
    """Run a real Argon2 verify for unknown users so response time does not reveal account existence."""
    verify_password(_dummy_hash(), password)


def check_password_policy(password: str, username: str) -> str | None:
    """Return a problem description, or None when the password is acceptable."""
    if len(password) < MIN_PASSWORD_LEN:
        return f"Password must be at least {MIN_PASSWORD_LEN} characters"
    if username.lower() in password.lower():
        return "Password must not contain the username"
    if len(set(password)) < 4:
        return "Password is too repetitive"
    return None


@lru_cache
def _signing_keys() -> tuple[str, str]:
    s = get_settings()
    private_pem = Path(s.jwt_private_key_path).read_text(encoding="utf-8")
    public_pem = Path(s.jwt_public_key_path).read_text(encoding="utf-8")
    if "PRIVATE KEY" not in private_pem or "PUBLIC KEY" not in public_pem:
        raise RuntimeError("JWT key files are not PEM-encoded keys")
    return private_pem, public_pem


def issue_token(user_id: int, scope: str, ttl_s: int) -> tuple[str, str, datetime]:
    s = get_settings()
    private_pem, _ = _signing_keys()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=ttl_s)
    jti = uuid.uuid4().hex
    claims = {
        "sub": str(user_id),
        "scope": scope,
        "jti": jti,
        "iat": now,
        "nbf": now,
        "exp": exp,
        "iss": s.jwt_issuer,
        "aud": s.jwt_audience,
    }
    token = jwt.encode(claims, private_pem, algorithm="RS256")
    return token, jti, exp


def decode_token(token: str, allowed_scopes: set[str]) -> dict:
    s = get_settings()
    _, public_pem = _signing_keys()
    claims = jwt.decode(
        token,
        public_pem,
        algorithms=["RS256"],  # pinned: rejects alg=none and HS256 key confusion
        audience=s.jwt_audience,
        issuer=s.jwt_issuer,
        options={"require": ["exp", "iat", "nbf", "sub", "jti", "iss", "aud", "scope"]},
    )
    if claims.get("scope") not in allowed_scopes:
        raise jwt.InvalidTokenError("token scope not permitted here")
    return claims


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    """Refresh tokens are stored as SHA-256 digests, never in plaintext."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@lru_cache
def _fernet() -> Fernet:
    return Fernet(Path(get_settings().totp_key_path).read_bytes().strip())


def encrypt_totp_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_totp_secret(ciphertext: str) -> str:
    return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")


def verify_totp(secret: str, code: str, last_step: int | None) -> int | None:
    """Return the matched 30-second step, or None. Steps at or before last_step are refused (replay protection)."""
    totp = pyotp.TOTP(secret, digits=6, interval=TOTP_STEP_S)
    current = int(datetime.now(timezone.utc).timestamp()) // TOTP_STEP_S
    for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * TOTP_STEP_S), code):
            return step
    return None


def validate_key_material() -> None:
    """Startup check: fail closed when signing keys or the TOTP key are missing or malformed."""
    _signing_keys()
    _fernet()
