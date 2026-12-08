"""Request and response models. extra='forbid' blocks mass assignment (for example role=admin).
Field constraints form the input allowlist."""
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

USERNAME_PATTERN = r"^[A-Za-z0-9_]{3,32}$"
STRICT = ConfigDict(extra="forbid")


class RegisterRequest(BaseModel):
    model_config = STRICT
    username: str = Field(pattern=USERNAME_PATTERN)
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    model_config = STRICT
    username: str = Field(pattern=USERNAME_PATTERN)
    password: str = Field(min_length=1, max_length=128)


class MfaTokenRequest(BaseModel):
    model_config = STRICT
    mfa_token: str = Field(min_length=20, max_length=2048)


class MfaVerifyRequest(BaseModel):
    model_config = STRICT
    mfa_token: str = Field(min_length=20, max_length=2048)
    code: str = Field(pattern=r"^\d{6}$")


class RegisterResponse(BaseModel):
    user_id: int
    message: str


class LoginResponse(BaseModel):
    status: Literal["mfa_required", "mfa_setup_required"]
    mfa_token: str


class MfaSetupResponse(BaseModel):
    otpauth_uri: str
    secret: str


class SessionResponse(BaseModel):
    status: Literal["authenticated"]
    expires_in: int


class MessageResponse(BaseModel):
    message: str


class ProfileResponse(BaseModel):
    id: int
    username: str
    role: Literal["customer", "admin"]
    mfa_enabled: bool
    created_at: str


class AuditEvent(BaseModel):
    id: int
    ts: str
    event: str
    outcome: str
    user_id: int | None
    ip: str | None
    details: dict[str, Any]


class AuditLogResponse(BaseModel):
    events: list[AuditEvent]
