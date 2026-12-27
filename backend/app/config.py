import math
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]
ExecutionMode = Literal["DEMO", "SANDBOX", "LIVE"]
_JWT_SECRET_CACHE_LOCK = threading.Lock()
_JWT_SECRET_CACHE: dict[Path, str] = {}


def _load_or_create_shared_jwt_secret(secret_path: Path) -> str:
    """Persist and share a fallback JWT signing secret next to the database."""
    resolved = secret_path.resolve()
    with _JWT_SECRET_CACHE_LOCK:
        cached = _JWT_SECRET_CACHE.get(resolved)
        if cached:
            return cached

    resolved.parent.mkdir(parents=True, exist_ok=True)
    secret_value: str | None = None
    for _ in range(10):
        try:
            fd = os.open(str(resolved), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            try:
                existing = resolved.read_text(encoding="utf-8").strip()
            except OSError:
                time.sleep(0.01)
                continue
            if existing:
                secret_value = existing
                break
            time.sleep(0.01)
            continue
        else:
            generated = secrets.token_urlsafe(48)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(generated)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                try:
                    resolved.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            secret_value = generated
            break

    if not secret_value:
        existing = resolved.read_text(encoding="utf-8").strip()
        if existing:
            secret_value = existing
        else:
            raise RuntimeError(f"Failed to initialize shared JWT secret at {resolved}")

    with _JWT_SECRET_CACHE_LOCK:
        _JWT_SECRET_CACHE[resolved] = secret_value
    return secret_value


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    app_env: str = "simulated"
    execution_mode: ExecutionMode = "DEMO"
    isolated_test_mode: bool = False
    execution_timeout_seconds: float = 15.0
    database_path: str = str(BASE_DIR / "backend" / "data" / "aegisops.db")
    policy_version: str = "v2.4-strict"
    default_operator_name: str = "Alex Kim"
    default_operator_initials: str = "AK"

    # Enterprise Authentication & Session Security
    auth_jwt_secret: str = ""
    auth_secret: str = ""  # Backward-compatible alias if set in older env files
    auth_jwt_algorithm: str = "HS256"
    auth_jwt_issuer: str = "aegisops"
    auth_jwt_audience: str = "aegisops-console"
    auth_access_token_minutes: int = 15
    auth_refresh_token_days: int = 7
    auth_password_reset_minutes: int = 15
    auth_max_failed_attempts: int = 5
    auth_lockout_minutes: int = 15
    auth_cookie_secure: bool = False
    auth_allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000,http://127.0.0.1:8000"
    auth_trusted_proxies: str = "127.0.0.1,::1"

    # Argon2id Hashing Parameters
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536
    argon2_parallelism: int = 4
    min_password_length: int = 15
    max_password_length: int = 256

    # SMTP Email Delivery Configuration
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_use_tls: bool = True
    app_base_url: str = "http://localhost:8000"

    # Machine Webhook Authentication
    alertmanager_webhook_secret: str = ""
    webhook_secret: str = ""

    # Shared Multi-Agent Foundation Configuration (Step 1.1–1.6)
    agents_enabled: bool = True
    triage_agent_enabled: bool = True
    root_cause_analysis_enabled: bool = True
    agent_execution_timeout_seconds: float = 30.0
    agent_max_payload_bytes: int = 65536
    triage_classification_enabled: bool = True
    triage_classification_min_confidence: float = 0.60
    triage_classification_high_confidence: float = 0.80
    triage_classification_min_margin: float = 0.10
    triage_assessment_enabled: bool = True
    triage_assessment_min_confidence: float = 0.60
    triage_assessment_high_confidence: float = 0.80
    triage_assessment_min_evidence_coverage: float = 0.50
    triage_assessment_policy_version: str = "1.0.0"
    triage_deduplication_enabled: bool = True
    triage_deduplication_policy_version: str = "1.0.0"
    triage_deduplication_fingerprint_version: str = "1.0.0"
    triage_deduplication_window_minutes: int = 30
    triage_deduplication_active_window_minutes: int = 1440
    triage_deduplication_clock_skew_seconds: int = 120
    triage_deduplication_near_threshold: float = 0.90
    triage_deduplication_possible_threshold: float = 0.75
    triage_deduplication_min_margin: float = 0.05
    triage_deduplication_min_evidence_coverage: float = 0.70
    triage_deduplication_high_confidence: float = 0.85
    triage_deduplication_max_candidates: int = 100
    triage_correlation_enabled: bool = True
    triage_correlation_policy_version: str = "1.1.0"
    triage_correlation_strong_window_minutes: int = 5
    triage_correlation_window_minutes: int = 30
    triage_correlation_extended_window_minutes: int = 120
    triage_correlation_active_window_minutes: int = 1440
    triage_correlation_clock_skew_seconds: int = 120
    triage_correlation_strong_threshold: float = 0.80
    triage_correlation_possible_threshold: float = 0.60
    triage_correlation_min_evidence_coverage: float = 0.60
    triage_correlation_high_confidence: float = 0.85
    triage_correlation_medium_confidence: float = 0.65
    triage_correlation_max_candidates: int = 200
    triage_correlation_max_graph_depth: int = 3
    triage_correlation_max_visited_nodes: int = 500
    triage_correlation_max_group_size: int = 50
    triage_correlation_max_group_depth: int = 3
    triage_correlation_temporal_decay_minutes: float = 15.0
    triage_correlation_min_dependency_reliability: float = 0.60
    triage_correlation_min_topology_reliability: float = 0.60
    triage_correlation_max_verification_age_days: int = 30
    triage_correlation_classification_cache_size: int = 2048
    triage_correlation_classification_cache_ttl_seconds: int = 300
    triage_correlation_diagnostics_enabled: bool = False

    # Agent 01 — Step 1.7 AI-Assisted Intelligent Triage & Correlation (disabled by default)
    triage_ai_enabled: bool = False
    triage_ai_provider: str = "gemini"
    triage_ai_model: str = ""
    triage_ai_timeout_seconds: float = 15.0
    triage_ai_max_retries: int = 1
    triage_ai_min_confidence: float = 0.75
    triage_ai_max_candidates: int = 10
    triage_ai_max_context_chars: int = 12000
    triage_ai_fallback_enabled: bool = True

    @field_validator(
        "triage_classification_min_confidence",
        "triage_classification_high_confidence",
        "triage_assessment_min_confidence",
        "triage_assessment_high_confidence",
        "triage_assessment_min_evidence_coverage",
        "triage_deduplication_near_threshold",
        "triage_deduplication_possible_threshold",
        "triage_deduplication_min_evidence_coverage",
        "triage_deduplication_high_confidence",
        "triage_correlation_strong_threshold",
        "triage_correlation_possible_threshold",
        "triage_correlation_min_evidence_coverage",
        "triage_correlation_high_confidence",
        "triage_correlation_medium_confidence",
        "triage_correlation_min_dependency_reliability",
        "triage_correlation_min_topology_reliability",
    )
    @classmethod
    def _validate_classification_confidence(cls, value: float) -> float:
        num = float(value)
        if not math.isfinite(num) or not (0.0 < num <= 1.0):
            raise ValueError("confidence and coverage thresholds must be > 0.0 and <= 1.0")
        return num

    @field_validator("triage_classification_min_margin", "triage_deduplication_min_margin")
    @classmethod
    def _validate_classification_margin(cls, value: float) -> float:
        num = float(value)
        if not math.isfinite(num) or not (0.0 <= num <= 1.0):
            raise ValueError("margin thresholds must be between 0.0 and 1.0")
        return num

    @field_validator(
        "triage_assessment_policy_version",
        "triage_deduplication_policy_version",
        "triage_deduplication_fingerprint_version",
        "triage_correlation_policy_version",
    )
    @classmethod
    def _validate_policy_version_str(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if not cleaned or len(cleaned) > 32:
            raise ValueError("policy/fingerprint version must be 1 to 32 non-blank characters")
        return cleaned

    @field_validator("triage_deduplication_window_minutes")
    @classmethod
    def _validate_dedup_window(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 10080:
            raise ValueError("triage_deduplication_window_minutes must be between 1 and 10080")
        return num

    @field_validator("triage_deduplication_active_window_minutes")
    @classmethod
    def _validate_dedup_active_window(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 43200:
            raise ValueError("triage_deduplication_active_window_minutes must be between 1 and 43200")
        return num

    @field_validator("triage_deduplication_clock_skew_seconds", "triage_correlation_clock_skew_seconds")
    @classmethod
    def _validate_dedup_clock_skew(cls, value: int) -> int:
        num = int(value)
        if num < 0 or num > 3600:
            raise ValueError("clock_skew_seconds must be between 0 and 3600")
        return num

    @field_validator("triage_correlation_strong_window_minutes", "triage_correlation_window_minutes", "triage_correlation_extended_window_minutes")
    @classmethod
    def _validate_corr_windows(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 10080:
            raise ValueError("correlation windows must be between 1 and 10080 minutes")
        return num

    @field_validator("triage_correlation_active_window_minutes")
    @classmethod
    def _validate_corr_active_window(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 43200:
            raise ValueError("triage_correlation_active_window_minutes must be between 1 and 43200")
        return num

    @field_validator("triage_correlation_max_candidates")
    @classmethod
    def _validate_corr_max_candidates(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 2000:
            raise ValueError("triage_correlation_max_candidates must be between 1 and 2000")
        return num

    @field_validator("triage_correlation_max_graph_depth", "triage_correlation_max_group_depth")
    @classmethod
    def _validate_corr_depth(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 10:
            raise ValueError("correlation traversal depth must be between 1 and 10")
        return num

    @field_validator("triage_correlation_max_visited_nodes")
    @classmethod
    def _validate_corr_visited_nodes(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 5000:
            raise ValueError("triage_correlation_max_visited_nodes must be between 1 and 5000")
        return num

    @field_validator("triage_correlation_max_group_size")
    @classmethod
    def _validate_corr_group_size(cls, value: int) -> int:
        num = int(value)
        if num < 2 or num > 500:
            raise ValueError("triage_correlation_max_group_size must be between 2 and 500")
        return num

    @field_validator("triage_correlation_temporal_decay_minutes")
    @classmethod
    def _validate_corr_decay(cls, value: float) -> float:
        num = float(value)
        if not math.isfinite(num) or num <= 0.0 or num > 10080.0:
            raise ValueError("triage_correlation_temporal_decay_minutes must be finite, > 0, and <= 10080")
        return num

    @field_validator("triage_correlation_max_verification_age_days")
    @classmethod
    def _validate_corr_verification_age(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 3650:
            raise ValueError("triage_correlation_max_verification_age_days must be between 1 and 3650")
        return num

    @field_validator("triage_correlation_classification_cache_size")
    @classmethod
    def _validate_corr_cache_size(cls, value: int) -> int:
        num = int(value)
        if num < 0 or num > 50000:
            raise ValueError("triage_correlation_classification_cache_size must be between 0 and 50000")
        return num

    @field_validator("triage_correlation_classification_cache_ttl_seconds")
    @classmethod
    def _validate_corr_cache_ttl(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 86400:
            raise ValueError("triage_correlation_classification_cache_ttl_seconds must be between 1 and 86400")
        return num

    @field_validator("triage_deduplication_max_candidates")
    @classmethod
    def _validate_dedup_max_candidates(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 1000:
            raise ValueError("triage_deduplication_max_candidates must be between 1 and 1000")
        return num

    @field_validator("triage_ai_provider")
    @classmethod
    def _validate_triage_ai_provider(cls, value: str) -> str:
        cleaned = (value or "gemini").strip().lower()
        if not cleaned or len(cleaned) > 32:
            raise ValueError("triage_ai_provider must be 1 to 32 non-blank characters")
        return cleaned

    @field_validator("triage_ai_timeout_seconds")
    @classmethod
    def _validate_triage_ai_timeout(cls, value: float) -> float:
        num = float(value)
        if not math.isfinite(num) or num <= 0.0 or num > 120.0:
            raise ValueError("triage_ai_timeout_seconds must be finite, > 0, and <= 120")
        return num

    @field_validator("triage_ai_max_retries")
    @classmethod
    def _validate_triage_ai_retries(cls, value: int) -> int:
        num = int(value)
        if num < 0 or num > 3:
            raise ValueError("triage_ai_max_retries must be between 0 and 3")
        return num

    @field_validator("triage_ai_min_confidence")
    @classmethod
    def _validate_triage_ai_min_confidence(cls, value: float) -> float:
        num = float(value)
        if not math.isfinite(num) or not (0.0 < num <= 1.0):
            raise ValueError("triage_ai_min_confidence must be > 0.0 and <= 1.0")
        return num

    @field_validator("triage_ai_max_candidates")
    @classmethod
    def _validate_triage_ai_max_candidates(cls, value: int) -> int:
        num = int(value)
        if num < 1 or num > 25:
            raise ValueError("triage_ai_max_candidates must be between 1 and 25")
        return num

    @field_validator("triage_ai_max_context_chars")
    @classmethod
    def _validate_triage_ai_max_context_chars(cls, value: int) -> int:
        num = int(value)
        if num < 1000 or num > 32000:
            raise ValueError("triage_ai_max_context_chars must be between 1000 and 32000")
        return num

    @model_validator(mode="after")
    def _validate_agent_threshold_relationships(self) -> "Settings":
        if self.triage_classification_high_confidence < self.triage_classification_min_confidence:
            raise ValueError(
                "triage_classification_high_confidence must be >= triage_classification_min_confidence"
            )
        if self.triage_assessment_high_confidence < self.triage_assessment_min_confidence:
            raise ValueError(
                "triage_assessment_high_confidence must be >= triage_assessment_min_confidence"
            )
        if self.triage_deduplication_possible_threshold > self.triage_deduplication_near_threshold:
            raise ValueError(
                "triage_deduplication_possible_threshold must be <= triage_deduplication_near_threshold"
            )
        if self.triage_deduplication_active_window_minutes < self.triage_deduplication_window_minutes:
            raise ValueError(
                "triage_deduplication_active_window_minutes must be >= triage_deduplication_window_minutes"
            )
        if self.triage_correlation_possible_threshold > self.triage_correlation_strong_threshold:
            raise ValueError(
                "triage_correlation_possible_threshold must be <= triage_correlation_strong_threshold"
            )
        if self.triage_correlation_medium_confidence > self.triage_correlation_high_confidence:
            raise ValueError(
                "triage_correlation_medium_confidence must be <= triage_correlation_high_confidence"
            )
        if not (
            self.triage_correlation_strong_window_minutes
            <= self.triage_correlation_window_minutes
            <= self.triage_correlation_extended_window_minutes
            <= self.triage_correlation_active_window_minutes
        ):
            raise ValueError(
                "correlation windows must satisfy strong <= standard <= extended <= active"
            )
        return self

    @field_validator("agent_execution_timeout_seconds")
    @classmethod
    def _validate_agent_timeout(cls, value: float) -> float:
        num = float(value)
        if num <= 0 or num > 600:
            raise ValueError("agent_execution_timeout_seconds must be > 0 and <= 600")
        return num

    @field_validator("agent_max_payload_bytes")
    @classmethod
    def _validate_agent_max_payload_bytes(cls, value: int) -> int:
        num = int(value)
        if num < 256 or num > 1048576:
            raise ValueError("agent_max_payload_bytes must be between 256 and 1048576")
        return num

    @field_validator("execution_mode", mode="before")
    @classmethod
    def _normalize_execution_mode(cls, value: str) -> str:
        norm = (value or "DEMO").strip().upper()
        if norm not in ("DEMO", "SANDBOX", "LIVE"):
            raise ValueError("execution_mode must be DEMO, SANDBOX, or LIVE")
        return norm

    @field_validator("auth_jwt_algorithm", mode="before")
    @classmethod
    def _validate_jwt_alg(cls, value: str) -> str:
        norm = (value or "HS256").strip().upper()
        if norm not in ("HS256", "HS384", "HS512"):
            raise ValueError("auth_jwt_algorithm must be HS256, HS384, or HS512")
        return norm

    @property
    def effective_jwt_secret(self) -> str:
        configured = (self.auth_jwt_secret or self.auth_secret).strip()
        if configured:
            return configured
        secret_path = Path(self.database_path).resolve().parent / ".jwt_secret"
        return _load_or_create_shared_jwt_secret(secret_path)

    @property
    def effective_webhook_secret(self) -> str:
        return self.alertmanager_webhook_secret or self.webhook_secret

    @property
    def allowed_origins_list(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.auth_allowed_origins.split(",") if o.strip()]

    @property
    def trusted_proxies_set(self) -> set[str]:
        return {p.strip() for p in self.auth_trusted_proxies.split(",") if p.strip()}


settings = Settings()
if settings.auth_jwt_secret and not settings.auth_secret:
    settings.auth_secret = settings.auth_jwt_secret
elif settings.auth_secret and not settings.auth_jwt_secret:
    settings.auth_jwt_secret = settings.auth_secret
