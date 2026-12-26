import getpass
import sys
from typing import Any, Callable

from fastapi import HTTPException

from backend.app.db.database import init_db
from backend.app.services.password_service import PasswordValidationError, validate_password_policy
from backend.app.services.user_service import normalize_email, user_service


def provision_admin(
    *,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
) -> dict[str, Any]:
    """Interactively provision an initial ADMIN account without hardcoded or default credentials."""
    init_db()

    full_name = input_fn("Administrator full name: ").strip()
    if len(full_name) < 2 or len(full_name) > 120:
        raise ValueError("Administrator name must be between 2 and 120 characters.")

    raw_email = input_fn("Administrator email: ").strip()
    norm_email = normalize_email(raw_email)

    if user_service.get_user_by_email(norm_email) is not None:
        raise ValueError(f"An account with email '{norm_email}' already exists.")

    password = getpass_fn("Administrator password (min 15 characters): ")
    confirm = getpass_fn("Confirm password: ")
    if password != confirm:
        raise ValueError("Passwords do not match.")

    validate_password_policy(password, email=norm_email, full_name=full_name)

    try:
        return user_service.create_user(
            full_name=full_name,
            email=norm_email,
            password=password,
            role="ADMIN",
            is_active=True,
            must_change_password=False,
            created_by="cli:create_admin",
            actor_id=None,
        )
    except HTTPException as exc:
        raise ValueError(exc.detail) from exc


def main() -> int:
    print("AegisOps Initial Administrator Provisioning")
    print("-" * 44)
    try:
        created = provision_admin()
        print(f"Created ADMIN user '{created['full_name']}' <{created['email']}> (id={created['id']}).")
        return 0
    except (ValueError, PasswordValidationError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nAborted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
