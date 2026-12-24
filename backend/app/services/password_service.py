import re
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

from backend.app.config import settings


# Local compromised / weak password blocklist (normalized lowercase)
_COMPROMISED_PASSWORD_BLOCKLIST: set[str] = {
    "password",
    "password123",
    "password1234",
    "password12345",
    "password123456",
    "password123456789",
    "123456789012345",
    "1234567890123456",
    "000000000000000",
    "111111111111111",
    "qwertyuiopasdfg",
    "qwertyuiopasdfgh",
    "administrator123",
    "adminpassword123",
    "aegisopsadmin123",
    "aegisopsoperator",
    "aegisopspassword",
    "correcthorsebatterystaple",
    "letmein123456789",
    "welcome123456789",
    "changeme12345678",
    "changemeplease123",
    "P@ssw0rd12345678".lower(),
    "iloveyou12345678",
    "trustno123456789",
}


class PasswordValidationError(ValueError):
    pass


def _build_hasher() -> PasswordHasher:
    return PasswordHasher(
        time_cost=settings.argon2_time_cost,
        memory_cost=settings.argon2_memory_cost,
        parallelism=settings.argon2_parallelism,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


def validate_password_policy(
    password: str,
    *,
    email: str | None = None,
    full_name: str | None = None,
) -> None:
    """Validate backend password policy without silent truncation."""
    if not isinstance(password, str):
        raise PasswordValidationError("Password must be a valid string.")
    if len(password) < settings.min_password_length:
        raise PasswordValidationError(
            f"Password must be at least {settings.min_password_length} characters long."
        )
    if len(password) > settings.max_password_length:
        raise PasswordValidationError(
            f"Password must not exceed {settings.max_password_length} characters."
        )
    if not password.strip():
        raise PasswordValidationError("Password cannot consist solely of whitespace.")

    normalized = re.sub(r"\s+", "", password).lower()
    if password.lower() in _COMPROMISED_PASSWORD_BLOCKLIST or normalized in _COMPROMISED_PASSWORD_BLOCKLIST:
        raise PasswordValidationError("Password appears on the compromised password blocklist.")

    # Reject single repeated character passwords (e.g., 'aaaaaaaaaaaaaaa')
    if len(set(password)) < 4:
        raise PasswordValidationError("Password has insufficient character variety.")

    # Reject sequential patterns like '123456789012345' or 'abcdefghijklmno'
    if normalized in "01234567890123456789" or normalized in "abcdefghijklmnopqrstuvwxyz":
        raise PasswordValidationError("Password is too predictable.")

    if email:
        local_part = email.strip().lower().split("@", 1)[0]
        if len(local_part) >= 4 and local_part in password.lower():
            raise PasswordValidationError("Password must not contain your email identifier.")

    if full_name:
        for part in full_name.strip().lower().split():
            if len(part) >= 4 and part in password.lower():
                raise PasswordValidationError("Password must not contain your name.")


def hash_password(
    password: str,
    *,
    email: str | None = None,
    full_name: str | None = None,
    enforce_policy: bool = True,
) -> str:
    if enforce_policy:
        validate_password_policy(password, email=email, full_name=full_name)
    return _build_hasher().hash(password)


def verify_and_check_rehash(password: str, stored_hash: str) -> tuple[bool, bool]:
    """Verify password against stored Argon2id hash and report if parameter rehash is needed."""
    if not password or not stored_hash:
        return False, False
    hasher = _build_hasher()
    try:
        valid = hasher.verify(stored_hash, password)
        if not valid:
            return False, False
        needs_rehash = hasher.check_needs_rehash(stored_hash)
        return True, needs_rehash
    except (VerificationError, InvalidHashError, ValueError):
        return False, False
