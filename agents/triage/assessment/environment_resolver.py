"""Deterministic environment resolver with explicit provenance and precedence."""

import re

from agents.triage.assessment.enums import EnvironmentLevel
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import EnvironmentResolution, ServiceMetadataInput
from agents.triage.schemas import NormalizedIncident

_ENV_ALIASES: dict[str, EnvironmentLevel] = {
    "prod": EnvironmentLevel.PRODUCTION,
    "production": EnvironmentLevel.PRODUCTION,
    "prd": EnvironmentLevel.PRODUCTION,
    "live": EnvironmentLevel.PRODUCTION,
    "stage": EnvironmentLevel.STAGING,
    "staging": EnvironmentLevel.STAGING,
    "stg": EnvironmentLevel.STAGING,
    "uat": EnvironmentLevel.STAGING,
    "dev": EnvironmentLevel.DEVELOPMENT,
    "development": EnvironmentLevel.DEVELOPMENT,
    "test": EnvironmentLevel.TEST,
    "testing": EnvironmentLevel.TEST,
    "qa": EnvironmentLevel.TEST,
}

_NAME_ENV_RE: tuple[tuple[EnvironmentLevel, re.Pattern[str]], ...] = (
    (EnvironmentLevel.PRODUCTION, re.compile(r"(?i)(?:^|[-_.\s])(prod|production|prd)(?:$|[-_.\s\d])")),
    (EnvironmentLevel.STAGING, re.compile(r"(?i)(?:^|[-_.\s])(staging|stage|stg|uat)(?:$|[-_.\s\d])")),
    (EnvironmentLevel.DEVELOPMENT, re.compile(r"(?i)(?:^|[-_.\s])(dev|development)(?:$|[-_.\s\d])")),
    (EnvironmentLevel.TEST, re.compile(r"(?i)(?:^|[-_.\s])(test|testing|qa)(?:$|[-_.\s\d])")),
)


def _normalize_env_token(raw: str | None) -> EnvironmentLevel | None:
    if not raw:
        return None
    return _ENV_ALIASES.get(raw.strip().lower())


def resolve_environment(
    incident: NormalizedIncident,
    policy: AssessmentPolicy,
    service_metadata: ServiceMetadataInput | None = None,
) -> EnvironmentResolution:
    """Resolve environment using strict precedence order.

    Precedence:
    1. Authoritative service inventory (explicit arg or policy.service_inventory).
    2. Trusted normalized incident.environment field.
    3. Validated monitoring labels (env / environment / cluster_env).
    4. Configured environment_mappings.
    5. Clearly marked naming-based inference (unverified, penalizes confidence).
    """
    inv = service_metadata
    if inv is None and incident.service:
        inv = policy.service_inventory.get(incident.service.strip().lower())
    if inv is not None and inv.environment is not None and inv.environment != EnvironmentLevel.UNKNOWN:
        return EnvironmentResolution(
            value=inv.environment,
            verified=True,
            source="trusted_service_inventory",
            confidence_penalty=0.0,
        )

    # Trusted incident.environment field
    parsed_env = _normalize_env_token(incident.environment)
    if parsed_env is not None:
        return EnvironmentResolution(
            value=parsed_env,
            verified=True,
            source="incident_environment",
            confidence_penalty=0.0,
        )

    # Validated monitoring labels
    for label_key in ("env", "environment", "cluster_env", "deployment_env"):
        for k, v in incident.labels.items():
            if str(k).strip().lower() == label_key and isinstance(v, str):
                label_env = _normalize_env_token(v)
                if label_env is not None:
                    return EnvironmentResolution(
                        value=label_env,
                        verified=True,
                        source=f"monitoring_label:{label_key}",
                        confidence_penalty=0.0,
                    )

    # Configured environment mappings (service or host)
    for key_candidate in (incident.service, incident.host):
        if not key_candidate:
            continue
        mapped = policy.environment_mappings.get(key_candidate.strip().lower())
        if mapped is not None and mapped != EnvironmentLevel.UNKNOWN:
            return EnvironmentResolution(
                value=mapped,
                verified=True,
                source="configured_environment_mapping",
                confidence_penalty=0.0,
            )

    # Clearly labeled naming-based inference (UNVERIFIED)
    for field_name, candidate in (("host", incident.host), ("service", incident.service)):
        if not candidate:
            continue
        for level, pattern in _NAME_ENV_RE:
            if pattern.search(candidate):
                return EnvironmentResolution(
                    value=level,
                    verified=False,
                    source=f"naming_inference:{field_name}",
                    confidence_penalty=0.10,
                    notes=(
                        f"Environment '{level.value}' was inferred from {field_name} naming "
                        "without an authoritative inventory mapping."
                    ),
                )

    return EnvironmentResolution(
        value=EnvironmentLevel.UNKNOWN,
        verified=False,
        source="unavailable",
        confidence_penalty=0.0,
        notes="No trusted environment metadata or mapping was available.",
    )
