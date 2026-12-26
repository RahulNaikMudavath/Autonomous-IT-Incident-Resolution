from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from backend.app.schemas.users import (
    AdminResetPasswordRequest,
    ProfileUpdateRequest,
    UserCreateRequest,
    UserListResponse,
    UserOut,
    UserUpdateRequest,
)
from backend.app.security.dependencies import AuthenticatedUser, require_active_user, require_admin
from backend.app.services.auth_service import auth_service
from backend.app.services.session_service import session_service
from backend.app.services.user_service import user_service


router = APIRouter(prefix="/api", tags=["users"])


@router.get("/profile", response_model=UserOut)
def get_profile(user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    record = user_service.get_user_by_id(user.id)
    if not record:
        raise HTTPException(status_code=404, detail="User not found")
    return record


@router.patch("/profile", response_model=UserOut)
def update_profile(
    body: ProfileUpdateRequest,
    user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    return user_service.update_own_profile(user_id=user.id, full_name=body.full_name)


@router.get("/users", response_model=UserListResponse)
def list_users(
    q: str = "",
    role: str = "all",
    status: str = "all",
    page: int = Query(1, ge=1),
    per_page: int = Query(10, ge=1, le=100),
    _admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return user_service.list_users(q=q, role=role, status=status, page=page, per_page=per_page)


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(
    body: UserCreateRequest,
    admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return user_service.create_user(
        full_name=body.full_name,
        email=body.email,
        password=body.password,
        role=body.role,
        is_active=body.is_active,
        must_change_password=body.must_change_password,
        created_by=admin.email,
        actor_id=admin.id,
    )


@router.get("/users/{user_id}", response_model=UserOut)
def get_user(
    user_id: str,
    _admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    record = user_service.get_user_by_id(user_id)
    if not record:
        raise HTTPException(status_code=404, detail="User not found")
    return record


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: str,
    body: UserUpdateRequest,
    admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return user_service.update_user(
        user_id=user_id,
        full_name=body.full_name,
        email=body.email,
        role=body.role,
        is_active=body.is_active,
        must_change_password=body.must_change_password,
        actor_email=admin.email,
        actor_id=admin.id,
    )


@router.post("/users/{user_id}/activate", response_model=UserOut)
def activate_user(
    user_id: str,
    admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return user_service.update_user(
        user_id=user_id,
        is_active=True,
        actor_email=admin.email,
        actor_id=admin.id,
    )


@router.post("/users/{user_id}/deactivate", response_model=UserOut)
def deactivate_user(
    user_id: str,
    admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return user_service.update_user(
        user_id=user_id,
        is_active=False,
        actor_email=admin.email,
        actor_id=admin.id,
    )


@router.post("/users/{user_id}/revoke-sessions")
def revoke_user_sessions(
    user_id: str,
    admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    record = user_service.get_user_by_id(user_id)
    if not record:
        raise HTTPException(status_code=404, detail="User not found")
    revoked = session_service.revoke_all_user_sessions(
        user_id=user_id,
        reason="revoked_by_admin",
        actor_email=admin.email,
        actor_id=admin.id,
    )
    return {"ok": True, "user_id": user_id, "revoked_sessions": revoked}


@router.post("/users/{user_id}/initiate-password-reset")
def initiate_user_password_reset(
    user_id: str,
    response: Response,
    body: AdminResetPasswordRequest | None = None,
    admin: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return auth_service.initiate_admin_password_reset(
        target_user_id=user_id,
        temporary_password=body.temporary_password if body else None,
        admin_email=admin.email,
        admin_id=admin.id,
    )
