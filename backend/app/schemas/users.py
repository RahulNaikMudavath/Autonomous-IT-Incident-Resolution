from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.app.config import settings


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1)
    role: str = Field(default="VIEWER")
    is_active: bool = True
    must_change_password: bool = True

    @field_validator("password")
    @classmethod
    def _check_password_length(cls, value: str) -> str:
        if len(value) > settings.max_password_length:
            raise ValueError(f"Password must not exceed {settings.max_password_length} characters.")
        return value


class UserUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    email: str | None = Field(default=None, min_length=3, max_length=254)
    role: str | None = None
    is_active: bool | None = None
    must_change_password: bool | None = None


class ProfileUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(..., min_length=2, max_length=120)


class AdminResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    temporary_password: str | None = Field(default=None)

    @field_validator("temporary_password")
    @classmethod
    def _check_password_length(cls, value: str | None) -> str | None:
        if value is not None and len(value) > settings.max_password_length:
            raise ValueError(f"Password must not exceed {settings.max_password_length} characters.")
        return value


class UserStatsOut(BaseModel):
    total: int
    active: int
    inactive: int


class UserOut(BaseModel):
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


class UserListResponse(BaseModel):
    total: int
    page: int
    per_page: int
    stats: UserStatsOut
    items: list[UserOut]
