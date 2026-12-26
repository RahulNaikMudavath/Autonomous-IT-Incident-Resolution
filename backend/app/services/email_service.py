from dataclasses import dataclass
from email.message import EmailMessage
import logging
import smtplib
import ssl
from typing import Protocol

from backend.app.config import settings

logger = logging.getLogger(__name__)


class EmailAdapter(Protocol):
    def send(self, *, to_email: str, subject: str, text_body: str) -> None: ...


@dataclass
class SentEmailRecord:
    to_email: str
    subject: str
    text_body: str


class InMemoryTestEmailAdapter:
    """Isolated test email adapter for automated verification without exposing tokens in API responses."""

    def __init__(self) -> None:
        self.sent: list[SentEmailRecord] = []

    def send(self, *, to_email: str, subject: str, text_body: str) -> None:
        self.sent.append(SentEmailRecord(to_email=to_email, subject=subject, text_body=text_body))


class EmailService:
    """SMTP delivery abstraction with explicit unconfigured detection."""

    def __init__(self) -> None:
        self._test_adapter: EmailAdapter | None = None

    def set_test_adapter(self, adapter: EmailAdapter | None) -> None:
        self._test_adapter = adapter

    @property
    def is_configured(self) -> bool:
        if self._test_adapter is not None:
            return True
        return bool((settings.smtp_host or "").strip() and (settings.smtp_from_email or "").strip())

    def send_email(self, *, to_email: str, subject: str, text_body: str) -> bool:
        if self._test_adapter is not None:
            self._test_adapter.send(to_email=to_email, subject=subject, text_body=text_body)
            return True

        if not self.is_configured:
            return False

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.smtp_from_email.strip()
        msg["To"] = to_email
        msg.set_content(text_body)

        with smtplib.SMTP(settings.smtp_host.strip(), settings.smtp_port, timeout=10) as client:
            if settings.smtp_use_tls:
                tls_context = ssl.create_default_context()
                client.starttls(context=tls_context)
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password)
            client.send_message(msg)
        return True

    def send_password_reset_email(
        self,
        *,
        to_email: str,
        full_name: str,
        raw_reset_token: str,
        expires_minutes: int,
    ) -> bool:
        base_url = settings.app_base_url.rstrip("/")
        reset_link = f"{base_url}/#/reset-password?token={raw_reset_token}"
        body = (
            f"Hello {full_name},\n\n"
            "A password reset was requested for your AegisOps account.\n"
            f"Use the single-use link below within {expires_minutes} minutes:\n\n"
            f"{reset_link}\n\n"
            "If you did not request this change, notify your security administrator immediately."
        )
        return self.send_email(
            to_email=to_email,
            subject="AegisOps Password Reset Request",
            text_body=body,
        )

    def send_password_changed_notification(self, *, to_email: str, full_name: str) -> bool:
        if not self.is_configured:
            return False
        body = (
            f"Hello {full_name},\n\n"
            "Your AegisOps account password was recently changed and all prior sessions were revoked.\n"
            "If you did not perform this action, contact your AegisOps administrator immediately."
        )
        try:
            return self.send_email(
                to_email=to_email,
                subject="AegisOps Password Changed",
                text_body=body,
            )
        except Exception as exc:
            logger.warning("Failed to send password change notification to %s: %s", to_email, exc)
            return False


email_service = EmailService()
