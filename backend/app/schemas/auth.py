from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.config import settings


def _validate_max_password_length(value: str) -> str:
    if len(value) > settings.max_password_length:
        raise ValueError(f"Password must not exceed {settings.max_password_length} characters.")
    return value


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1)

    @field_validator("password")
    @classmethod
    def _check_password_length(cls, value: str) -> str:
        return _validate_max_password_length(value)


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=1)

    @field_validator("current_password", "new_password")
    @classmethod
    def _check_password_length(cls, value: str) -> str:
        return _validate_max_password_length(value)


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(..., min_length=3, max_length=254)


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(..., min_length=8, max_length=512)
    new_password: str = Field(..., min_length=1)

    @field_validator("new_password")
    @classmethod
    def _check_password_length(cls, value: str) -> str:
        return _validate_max_password_length(value)


class AuthUserOut(BaseModel):
    id: str
    full_name: str
    email: str
    role: str
    is_active: bool
    must_change_password: bool
    locked_until: str | None = None
    last_login_at: str | None = None
    password_changed_at: str
    created_at: str
    updated_at: str
    created_by: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: AuthUserOut


class AuthSessionOut(BaseModel):
    id: str
    created_at: str
    expires_at: str
    last_used_at: str | None = None
    revoked_at: str | None = None
    revoke_reason: str | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    is_current: bool
    is_active: bool


class AuthSessionListResponse(BaseModel):
    items: list[AuthSessionOut]
