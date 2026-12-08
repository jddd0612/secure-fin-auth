"""Central configuration. Fails closed: invalid security-critical settings raise at startup."""
import os
from dataclasses import dataclass
from functools import lru_cache

from dotenv import load_dotenv

load_dotenv()

MAX_ACCESS_TTL_S = 900  # Q2 blueprint: 15-minute access tokens


def _env(name: str, default: str) -> str:
    value = os.getenv(name, default)
    if value is None or not value.strip():
        raise RuntimeError(f"Missing required configuration: {name}")
    return value.strip()


@dataclass(frozen=True)
class Settings:
    database_path: str
    jwt_private_key_path: str
    jwt_public_key_path: str
    totp_key_path: str
    jwt_issuer: str
    jwt_audience: str
    access_token_ttl_s: int
    refresh_token_ttl_s: int
    mfa_token_ttl_s: int
    argon2_time_cost: int
    argon2_memory_cost_kib: int
    argon2_parallelism: int
    login_ip_limit: int
    login_account_limit: int
    mfa_attempt_limit: int
    enable_api_docs: bool


@lru_cache
def get_settings() -> Settings:
    access_ttl = int(_env("ACCESS_TOKEN_TTL_S", "900"))
    if not 60 <= access_ttl <= MAX_ACCESS_TTL_S:
        raise RuntimeError(f"ACCESS_TOKEN_TTL_S must be between 60 and {MAX_ACCESS_TTL_S}")
    return Settings(
        database_path=_env("DATABASE_PATH", "./data/app.db"),
        jwt_private_key_path=_env("JWT_PRIVATE_KEY_PATH", "./certs/jwt_private.pem"),
        jwt_public_key_path=_env("JWT_PUBLIC_KEY_PATH", "./certs/jwt_public.pem"),
        totp_key_path=_env("TOTP_KEY_PATH", "./certs/totp_enc.key"),
        jwt_issuer=_env("JWT_ISSUER", "securefin-auth"),
        jwt_audience=_env("JWT_AUDIENCE", "securefin-portal"),
        access_token_ttl_s=access_ttl,
        refresh_token_ttl_s=int(_env("REFRESH_TOKEN_TTL_S", "604800")),
        mfa_token_ttl_s=int(_env("MFA_TOKEN_TTL_S", "300")),
        argon2_time_cost=int(_env("ARGON2_TIME_COST", "3")),
        argon2_memory_cost_kib=int(_env("ARGON2_MEMORY_COST_KIB", "65536")),
        argon2_parallelism=int(_env("ARGON2_PARALLELISM", "4")),
        login_ip_limit=int(_env("LOGIN_IP_LIMIT_PER_MIN", "10")),
        login_account_limit=int(_env("LOGIN_ACCOUNT_LIMIT_PER_15MIN", "5")),
        mfa_attempt_limit=int(_env("MFA_ATTEMPT_LIMIT_PER_15MIN", "5")),
        enable_api_docs=_env("ENABLE_API_DOCS", "false").lower() == "true",
    )
