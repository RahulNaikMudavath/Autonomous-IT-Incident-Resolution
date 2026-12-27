"""Regression tests guaranteeing Settings, AgentFoundationConfig, and DeduplicationPolicy parity."""

from pathlib import Path

from pydantic import ValidationError
import pytest

from agents.core.config import AgentFoundationConfig, load_agent_config
from agents.core.registry import AgentRegistry, initialize_agent_registry
from agents.triage.deduplication.policy import DeduplicationPolicy
from backend.app.config import Settings


REQUIRED_DEDUPLICATION_SETTINGS: tuple[str, ...] = (
    "triage_deduplication_enabled",
    "triage_deduplication_policy_version",
    "triage_deduplication_fingerprint_version",
    "triage_deduplication_window_minutes",
    "triage_deduplication_active_window_minutes",
    "triage_deduplication_clock_skew_seconds",
    "triage_deduplication_near_threshold",
    "triage_deduplication_possible_threshold",
    "triage_deduplication_min_margin",
    "triage_deduplication_min_evidence_coverage",
    "triage_deduplication_high_confidence",
    "triage_deduplication_max_candidates",
)


REQUIRED_CORRELATION_SETTINGS: tuple[str, ...] = (
    "triage_correlation_enabled",
    "triage_correlation_policy_version",
    "triage_correlation_strong_window_minutes",
    "triage_correlation_window_minutes",
    "triage_correlation_extended_window_minutes",
    "triage_correlation_active_window_minutes",
    "triage_correlation_clock_skew_seconds",
    "triage_correlation_strong_threshold",
    "triage_correlation_possible_threshold",
    "triage_correlation_min_evidence_coverage",
    "triage_correlation_high_confidence",
    "triage_correlation_medium_confidence",
    "triage_correlation_max_candidates",
    "triage_correlation_max_graph_depth",
    "triage_correlation_max_visited_nodes",
    "triage_correlation_max_group_size",
    "triage_correlation_max_group_depth",
    "triage_correlation_temporal_decay_minutes",
    "triage_correlation_min_dependency_reliability",
    "triage_correlation_min_topology_reliability",
    "triage_correlation_max_verification_age_days",
    "triage_correlation_classification_cache_size",
    "triage_correlation_classification_cache_ttl_seconds",
    "triage_correlation_diagnostics_enabled",
)


def _clear_agent_env(monkeypatch: pytest.MonkeyPatch) -> None:
    prefixes = ("AGENTS_", "AGENT_", "TRIAGE_")
    import os

    for key in list(os.environ.keys()):
        if key.upper().startswith(prefixes):
            monkeypatch.delenv(key, raising=False)


def test_settings_declares_every_required_agent_configuration_field():
    expected_settings_fields = {
        "agents_enabled",
        "triage_agent_enabled",
        "agent_execution_timeout_seconds",
        "agent_max_payload_bytes",
        "triage_classification_enabled",
        "triage_classification_min_confidence",
        "triage_classification_high_confidence",
        "triage_classification_min_margin",
        "triage_assessment_enabled",
        "triage_assessment_min_confidence",
        "triage_assessment_high_confidence",
        "triage_assessment_min_evidence_coverage",
        "triage_assessment_policy_version",
        *REQUIRED_DEDUPLICATION_SETTINGS,
        *REQUIRED_CORRELATION_SETTINGS,
    }
    missing = expected_settings_fields - set(Settings.model_fields.keys())
    assert not missing, f"Settings is missing required agent fields: {sorted(missing)}"

    # Every AgentFoundationConfig field maps cleanly to Settings
    config_fields = set(AgentFoundationConfig.model_fields.keys())
    for field_name in REQUIRED_DEDUPLICATION_SETTINGS:
        assert field_name in config_fields


def test_default_settings_load_without_local_env_file(monkeypatch: pytest.MonkeyPatch):
    _clear_agent_env(monkeypatch)
    clean_settings = Settings(_env_file=None)
    policy = DeduplicationPolicy()

    assert clean_settings.agents_enabled is True
    assert clean_settings.triage_agent_enabled is True
    assert clean_settings.triage_classification_enabled is True
    assert clean_settings.triage_assessment_enabled is True
    assert clean_settings.triage_deduplication_enabled is policy.enabled
    assert clean_settings.triage_deduplication_policy_version == policy.policy_version
    assert clean_settings.triage_deduplication_fingerprint_version == policy.fingerprint_version
    assert clean_settings.triage_deduplication_window_minutes == policy.window_minutes
    assert clean_settings.triage_deduplication_active_window_minutes == policy.active_window_minutes
    assert clean_settings.triage_deduplication_clock_skew_seconds == policy.clock_skew_seconds
    assert clean_settings.triage_deduplication_near_threshold == policy.near_threshold
    assert clean_settings.triage_deduplication_possible_threshold == policy.possible_threshold
    assert clean_settings.triage_deduplication_min_margin == policy.min_margin
    assert clean_settings.triage_deduplication_min_evidence_coverage == policy.min_evidence_coverage
    assert clean_settings.triage_deduplication_high_confidence == policy.high_confidence
    assert clean_settings.triage_deduplication_max_candidates == policy.max_candidates


def test_load_agent_config_succeeds_and_matches_deduplication_toggle(monkeypatch: pytest.MonkeyPatch):
    import backend.app.config as cfg_mod

    _clear_agent_env(monkeypatch)
    clean_settings = Settings(_env_file=None)
    monkeypatch.setattr(cfg_mod, "settings", clean_settings)

    cfg = load_agent_config()
    assert cfg.triage_deduplication_enabled is True
    assert cfg.safe_snapshot()["triage_deduplication_enabled"] is True

    # Disabling deduplication via settings propagates cleanly
    clean_settings.triage_deduplication_enabled = False
    disabled_cfg = load_agent_config()
    assert disabled_cfg.triage_deduplication_enabled is False
    assert disabled_cfg.safe_snapshot()["triage_deduplication_enabled"] is False


def test_environment_variable_overrides_work_without_env_file(monkeypatch: pytest.MonkeyPatch):
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_ENABLED", "false")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_POLICY_VERSION", "1.0.0")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_FINGERPRINT_VERSION", "1.0.0")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_WINDOW_MINUTES", "45")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_ACTIVE_WINDOW_MINUTES", "2880")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_CLOCK_SKEW_SECONDS", "60")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_NEAR_THRESHOLD", "0.92")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_POSSIBLE_THRESHOLD", "0.78")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_MIN_MARGIN", "0.08")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_MIN_EVIDENCE_COVERAGE", "0.65")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_HIGH_CONFIDENCE", "0.88")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_MAX_CANDIDATES", "50")

    overridden = Settings(_env_file=None)
    assert overridden.triage_deduplication_enabled is False
    assert overridden.triage_deduplication_window_minutes == 45
    assert overridden.triage_deduplication_active_window_minutes == 2880
    assert overridden.triage_deduplication_clock_skew_seconds == 60
    assert overridden.triage_deduplication_near_threshold == 0.92
    assert overridden.triage_deduplication_possible_threshold == 0.78
    assert overridden.triage_deduplication_min_margin == 0.08
    assert overridden.triage_deduplication_min_evidence_coverage == 0.65
    assert overridden.triage_deduplication_high_confidence == 0.88
    assert overridden.triage_deduplication_max_candidates == 50


def test_invalid_settings_policy_values_are_rejected(monkeypatch: pytest.MonkeyPatch):
    _clear_agent_env(monkeypatch)
    invalid_cases = [
        {"triage_deduplication_window_minutes": 0},
        {"triage_deduplication_window_minutes": 10081},
        {"triage_deduplication_active_window_minutes": 15, "triage_deduplication_window_minutes": 30},
        {"triage_deduplication_clock_skew_seconds": -1},
        {"triage_deduplication_clock_skew_seconds": 3601},
        {"triage_deduplication_near_threshold": 0.70, "triage_deduplication_possible_threshold": 0.80},
        {"triage_deduplication_near_threshold": float("nan")},
        {"triage_deduplication_min_margin": 1.5},
        {"triage_deduplication_max_candidates": 0},
        {"triage_deduplication_max_candidates": 1001},
        {"triage_deduplication_policy_version": "   "},
        {"triage_classification_min_confidence": 0.90, "triage_classification_high_confidence": 0.70},
        {"triage_assessment_min_confidence": 0.90, "triage_assessment_high_confidence": 0.70},
    ]
    for kwargs in invalid_cases:
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **kwargs)


def test_agent_registration_and_env_example_parity():
    reg = AgentRegistry()
    initialize_agent_registry(reg)
    assert reg.contains("triage_correlation")
    meta = reg.get_metadata("triage_correlation")
    assert "incident_classification" in meta.capabilities
    assert "severity_assessment" in meta.capabilities
    assert "incident_deduplication" in meta.capabilities
    assert "incident_correlation" in meta.capabilities

    env_example = Path(__file__).resolve().parents[1] / ".env.example"
    declared_env_keys = {
        line.split("=", 1)[0].strip().lower()
        for line in env_example.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#") and "=" in line
    }
    for field_name in (*REQUIRED_DEDUPLICATION_SETTINGS, *REQUIRED_CORRELATION_SETTINGS):
        assert field_name in declared_env_keys, f"{field_name} missing from .env.example"
