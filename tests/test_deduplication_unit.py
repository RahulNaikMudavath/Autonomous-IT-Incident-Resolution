"""Unit tests for Step 1.5 Incident Deduplication (Scenarios A–O, fingerprints, similarity, temporal, policy)."""

from datetime import datetime, timezone

from pydantic import ValidationError
import pytest

from agents.triage.deduplication import (
    DeduplicationConfidenceWeights,
    DeduplicationDecision,
    DeduplicationEngine,
    DeduplicationMatchMethod,
    DeduplicationPolicy,
    DeduplicationPolicyRegistry,
    SimilarityWeights,
    SourceEventStatus,
    combined_text_similarity,
    cosine_similarity,
    generate_fingerprints,
    jaccard_similarity,
    normalize_symptom_text,
    resolve_identity,
)
from agents.triage.normalizer import finalize_normalized_incident
from agents.triage.schemas import NormalizedIncident

FIXED_NOW = datetime(2026, 12, 27, 4, 0, 0, tzinfo=timezone.utc)


def _inc(
    incident_id: str,
    *,
    source: str = "manual",
    source_event_id: str | None = None,
    title: str = "High CPU usage on web-03",
    description: str = "CPU utilization high on web-03.",
    service: str | None = "web-frontend",
    host: str | None = "web-03",
    environment: str | None = "production",
    alert_name: str | None = "HighCPU",
    reported_severity: str | None = "High",
    status: str | None = "Investigating",
    occurred_at: str | None = "2026-12-27T03:50:00Z",
    labels: dict | None = None,
    metadata: dict | None = None,
) -> NormalizedIncident:
    return finalize_normalized_incident(
        incident_id=incident_id,
        source=source,  # type: ignore[arg-type]
        source_event_id=source_event_id,
        title=title,
        description=description,
        service=service,
        host=host,
        environment=environment,
        alert_name=alert_name,
        reported_severity=reported_severity,  # type: ignore[arg-type]
        status=status,
        occurred_at=occurred_at,
        labels=labels or {},
        metadata=metadata or {},
    )


def _engine() -> DeduplicationEngine:
    return DeduplicationEngine(policy=DeduplicationPolicy(persist_fingerprints=False))


# ---- Policy validation ----
def test_deduplication_policy_validation():
    with pytest.raises(ValidationError):
        SimilarityWeights(
            title_similarity=0.5,
            description_similarity=0.2,
            service_identity=0.2,
            resource_identity=0.2,
            classification_compatibility=0.1,
            alert_signature=0.1,
            temporal_proximity=0.1,
        )
    with pytest.raises(ValidationError):
        DeduplicationConfidenceWeights(
            identity_reliability=0.5,
            evidence_coverage=0.5,
            evidence_consistency=0.2,
            match_uniqueness=0.1,
            temporal_reliability=0.1,
        )
    with pytest.raises(ValidationError):
        DeduplicationPolicy(possible_threshold=0.95, near_threshold=0.80)
    with pytest.raises(ValidationError):
        DeduplicationPolicy(window_minutes=120, active_window_minutes=60)
    with pytest.raises(ValidationError):
        DeduplicationPolicy(jaccard_weight=0.8, cosine_weight=0.8)

    reg = DeduplicationPolicyRegistry()
    assert reg.get().policy_version == "1.0.0"
    with pytest.raises(ValueError):
        reg.register("1.0.0", DeduplicationPolicy())


# ---- Fingerprint determinism & isolation ----
def test_fingerprint_determinism_label_order_and_namespace_isolation():
    a = _inc(
        "INC-1",
        source="alertmanager",
        source_event_id="evt-1",
        labels={"b": "2", "a": "1", "cluster": "prod-eu", "job": "web"},
        metadata={"token": "secret-should-not-matter", "occurrence_id": "occ-1"},
    )
    b = _inc(
        "INC-2",
        source="alertmanager",
        source_event_id="evt-1",
        labels={"job": "web", "cluster": "prod-eu", "a": "1", "b": "2"},
        metadata={"token": "different-secret", "occurrence_id": "occ-1"},
    )
    fp_a = generate_fingerprints(resolve_identity(a), title=a.title)
    fp_b = generate_fingerprints(resolve_identity(b), title=b.title)
    assert fp_a.source_event is not None and fp_b.source_event is not None
    assert fp_a.source_event.fingerprint_hash == fp_b.source_event.fingerprint_hash
    assert fp_a.alert_condition.fingerprint_hash == fp_b.alert_condition.fingerprint_hash  # type: ignore[union-attr]
    assert fp_a.occurrence.fingerprint_hash == fp_b.occurrence.fingerprint_hash  # type: ignore[union-attr]

    # Different source system or integration namespace produces DIFFERENT source_event hash
    c = _inc("INC-3", source="webhook", source_event_id="evt-1")
    fp_c = generate_fingerprints(resolve_identity(c), title=c.title)
    assert fp_a.source_event.fingerprint_hash != fp_c.source_event.fingerprint_hash  # type: ignore[union-attr]

    d = _inc(
        "INC-4",
        source="alertmanager",
        source_event_id="evt-1",
        metadata={"source_integration_id": "am-us-west"},
    )
    fp_d = generate_fingerprints(resolve_identity(d), title=d.title)
    assert fp_a.source_event.fingerprint_hash != fp_d.source_event.fingerprint_hash  # type: ignore[union-attr]


# ---- Text normalization & similarity ----
def test_text_normalization_and_similarity_preserve_technical_distinctions():
    assert jaccard_similarity([], []) == 0.0
    assert cosine_similarity([], ["cpu"]) == 0.0

    pol = DeduplicationPolicy()
    sim_equiv, rem = combined_text_similarity("High CPU usage on web-03", "CPU utilization high on web-03", pol)
    assert not rem
    assert sim_equiv is not None and sim_equiv >= 0.90

    _n1, t1, _ = normalize_symptom_text("HTTP 401 on web-03")
    _n2, t2, _ = normalize_symptom_text("HTTP 503 on web-04")
    assert "401" in t1 and "web-03" in t1
    assert "503" in t2 and "web-04" in t2

    # Generic remediation-only phrase must not yield a match score
    sim_rem, is_rem = combined_text_similarity("Service restored successfully", "Service restored successfully", pol)
    assert is_rem is True
    assert sim_rem is None


# ---- Scenarios A through O ----
def test_scenario_a_b_source_event_replay_and_exact_duplicate():
    eng = _engine()
    c1 = _inc("INC-A1", source="alertmanager", source_event_id="am-42", occurred_at="2026-12-27T03:50:00Z")
    inc = _inc("INC-A2", source="alertmanager", source_event_id="am-42", occurred_at="2026-12-27T03:51:00Z")
    res = eng.deduplicate(inc, candidates_override=[(c1, None)], assessed_at=FIXED_NOW)
    assert res.decision == DeduplicationDecision.EXACT_DUPLICATE
    assert res.source_event_status == SourceEventStatus.REPLAYED_EVENT
    assert res.canonical_incident_id == "INC-A1"
    assert res.confidence < 1.0  # Never literal 1.0 purely from hash match


def test_scenario_c_near_duplicate_and_j_cross_source():
    eng = _engine()
    c1 = _inc("INC-C1", source="alertmanager", title="High CPU usage on web-03", description="CPU utilization high on web-03.", occurred_at="2026-12-27T03:50:00Z")
    inc = _inc("INC-C2", source="webhook", title="CPU utilization high on web-03", description="High CPU usage on web-03.", occurred_at="2026-12-27T03:54:00Z")
    res = eng.deduplicate(inc, candidates_override=[(c1, None)], assessed_at=FIXED_NOW)
    assert res.decision == DeduplicationDecision.NEAR_DUPLICATE
    assert res.is_duplicate_recommended is True
    assert res.canonical_incident_id == "INC-C1"
    assert res.match_method == DeduplicationMatchMethod.WEIGHTED_SIMILARITY


def test_scenario_d_e_f_n_o_false_duplicate_prevention():
    eng = _engine()
    base = _inc("INC-BASE", host="web-03", environment="production", alert_name="HighCPU", occurred_at="2026-12-27T03:50:00Z")

    # D: Different host
    diff_host = _inc("INC-D", host="web-04", title="High CPU usage on web-04", description="CPU utilization high on web-04.", occurred_at="2026-12-27T03:52:00Z")
    assert eng.deduplicate(diff_host, candidates_override=[(base, None)], assessed_at=FIXED_NOW).decision == DeduplicationDecision.NOT_DUPLICATE

    # E: Different environment
    diff_env = _inc("INC-E", environment="staging", occurred_at="2026-12-27T03:52:00Z")
    assert eng.deduplicate(diff_env, candidates_override=[(base, None)], assessed_at=FIXED_NOW).decision == DeduplicationDecision.NOT_DUPLICATE

    # F: Different alert condition
    diff_alert = _inc("INC-F", alert_name="HighMemory", title="High memory on web-03", description="Memory usage high.", occurred_at="2026-12-27T03:52:00Z")
    assert eng.deduplicate(diff_alert, candidates_override=[(base, None)], assessed_at=FIXED_NOW).decision == DeduplicationDecision.NOT_DUPLICATE

    # N: Identical event ID in different source namespaces
    ns_a = _inc("INC-NA", source="alertmanager", source_event_id="dup-99", service="auth", host="auth-01", alert_name="DNSTimeout", title="DNS timeout", description="NXDOMAIN")
    ns_b = _inc("INC-NB", source="webhook", source_event_id="dup-99", service="billing", host="bill-02", alert_name="QueueLag", title="Queue lag", description="Kafka backlog")
    assert eng.deduplicate(ns_b, candidates_override=[(ns_a, None)], assessed_at=FIXED_NOW).decision == DeduplicationDecision.NOT_DUPLICATE

    # O: Remediation-only generic descriptions
    rem_a = _inc("INC-OA", title="Service restored successfully", description="Investigation completed.")
    rem_b = _inc("INC-OB", title="Service restored successfully", description="Investigation completed.")
    assert eng.deduplicate(rem_b, candidates_override=[(rem_a, None)], assessed_at=FIXED_NOW).decision == DeduplicationDecision.NOT_DUPLICATE


def test_scenario_g_h_temporal_recovery_and_active_continuity():
    eng = _engine()
    resolved = _inc("INC-G1", status="Resolved", occurred_at="2026-12-26T10:00:00Z")
    new_fire = _inc("INC-G2", status="Investigating", occurred_at="2026-12-27T03:55:00Z")
    assert eng.deduplicate(new_fire, candidates_override=[(resolved, None)], assessed_at=FIXED_NOW).decision == DeduplicationDecision.NOT_DUPLICATE

    # Active incident within extended 24h window remains eligible
    active = _inc("INC-H1", status="Investigating", occurred_at="2026-12-26T15:00:00Z")
    cont = _inc("INC-H2", status="Investigating", occurred_at="2026-12-27T03:55:00Z")
    res_h = eng.deduplicate(cont, candidates_override=[(active, None)], assessed_at=FIXED_NOW)
    assert res_h.decision in (DeduplicationDecision.NEAR_DUPLICATE, DeduplicationDecision.POSSIBLE_DUPLICATE)


def test_scenario_i_k_l_m_missing_ambiguous_escalation_and_self():
    eng = _engine()
    # I: Missing resource & service identity -> INSUFFICIENT_EVIDENCE
    m1 = _inc("INC-I1", service=None, host=None, environment=None, alert_name=None, title="Slow page", description="Slowness", occurred_at=None)
    m2 = _inc("INC-I2", service=None, host=None, environment=None, alert_name=None, title="Slow page", description="Slowness", occurred_at=None)
    assert eng.deduplicate(m2, candidates_override=[(m1, None)], assessed_at=FIXED_NOW).decision == DeduplicationDecision.INSUFFICIENT_EVIDENCE

    # K: Ambiguous similarly plausible candidates
    c1 = _inc("INC-K1", occurred_at="2026-12-27T03:51:00Z")
    c2 = _inc("INC-K2", occurred_at="2026-12-27T03:52:00Z")
    inc_k = _inc("INC-K3", occurred_at="2026-12-27T03:53:00Z")
    res_k = eng.deduplicate(inc_k, candidates_override=[(c1, None), (c2, None)], assessed_at=FIXED_NOW)
    assert res_k.decision == DeduplicationDecision.AMBIGUOUS
    assert res_k.requires_human_review is True
    assert res_k.canonical_incident_id is None

    # L: Severity escalation preserved & flagged for review
    low_c = _inc("INC-L1", reported_severity="Low", occurred_at="2026-12-27T03:50:00Z")
    crit_i = _inc("INC-L2", reported_severity="Critical", occurred_at="2026-12-27T03:52:00Z")
    res_l = eng.deduplicate(crit_i, candidates_override=[(low_c, None)], assessed_at=FIXED_NOW)
    assert res_l.severity_escalation_detected is True
    assert res_l.requires_human_review is True

    # M: Self-matching prevented
    self_res = eng.deduplicate(c1, candidates_override=[(c1, None)], assessed_at=FIXED_NOW)
    assert self_res.decision == DeduplicationDecision.NOT_DUPLICATE
    assert self_res.candidate_summary.evaluated == 0


def test_disabled_deduplication_returns_disabled():
    eng = DeduplicationEngine(policy=DeduplicationPolicy(enabled=False))
    res = eng.deduplicate(_inc("INC-DIS"), assessed_at=FIXED_NOW)
    assert res.decision == DeduplicationDecision.DISABLED
    assert res.is_duplicate_recommended is False


# ---- Step 1.5.1 Identity, Source Event Status, Negative Confidence & Rejection Diagnostics ----
def test_step_1_5_1_typed_identity_extraction_and_provenance():
    from agents.triage.classification import IncidentClassifier
    from agents.triage.deduplication.enums import IdentityVerificationStatus, ResourceType

    clf = IncidentClassifier()

    cases = [
        ("High CPU on web-03", "web-03", ResourceType.HOST, None),
        ("Disk usage at 94% on prod-db-02", "prod-db-02", ResourceType.DATABASE_INSTANCE, "production"),
        ("Redis replication lag > 12s on cache-02", "cache-02", ResourceType.CACHE_INSTANCE, None),
        ("Node memory pressure on k8s-prod-09", "k8s-prod-09", ResourceType.NODE, "production"),
        ("Pod CrashLoopBackOff on payments-api", "payments-api", ResourceType.SERVICE, None),
        ("Kafka consumer lag on billing-events", "billing-events", ResourceType.KAFKA_TOPIC, None),
        ("DNS resolution timeout on auth-worker", "auth-worker", ResourceType.SERVICE, None),
    ]
    for title, exp_val, exp_type, exp_env in cases:
        inc = _inc("INC-T", service="svc-generic", host=None, environment=None, alert_name=None, title=title, description=title)
        ident = resolve_identity(inc, classification=clf.classify(inc))
        assert ident.resource_detail.value == exp_val, (title, ident.resource_detail)
        assert ident.resource_detail.resource_type == exp_type, (title, ident.resource_detail)
        assert ident.resource_detail.verification_status == IdentityVerificationStatus.INFERRED
        assert ident.resource_verified is False
        # Service name must NEVER be overwritten or treated as hostname
        assert ident.service_detail.value == "svc-generic"
        assert ident.service_detail.resource_type == ResourceType.SERVICE
        if exp_env is not None:
            assert ident.environment == exp_env
            assert ident.environment_verified is False
            assert ident.environment_verification_status == IdentityVerificationStatus.INFERRED

    # Incident without resource pattern stays UNKNOWN (never invented)
    no_res = _inc("INC-N", service="edge-ingress", host=None, environment=None, alert_name=None, title="SSL certificate expiring in 5 days", description="")
    ident_no = resolve_identity(no_res)
    assert ident_no.resource_detail.value is None
    assert ident_no.resource_detail.verification_status == IdentityVerificationStatus.UNKNOWN


def test_step_1_5_1_source_event_status_unknown_without_event_id():
    eng = _engine()
    inc_no_id = _inc("INC-M1", source="database", source_event_id=None)
    res = eng.deduplicate(inc_no_id, candidates_override=[], assessed_at=FIXED_NOW)
    assert res.source_event_status == SourceEventStatus.UNKNOWN

    inc_manual = _inc("INC-M2", source="manual", source_event_id="evt-123")
    res_m = eng.deduplicate(inc_manual, candidates_override=[], assessed_at=FIXED_NOW)
    assert res_m.source_event_status == SourceEventStatus.UNKNOWN

    inc_am = _inc("INC-M3", source="alertmanager", source_event_id="am-new-999")
    res_am = eng.deduplicate(inc_am, candidates_override=[], assessed_at=FIXED_NOW)
    assert res_am.source_event_status == SourceEventStatus.NEW_EVENT


def test_step_1_5_1_rejected_candidate_diagnostics_and_negative_confidence():
    from agents.triage.deduplication.enums import RejectionReasonCode

    eng = _engine()
    base = _inc("INC-R1", host="web-03", environment="production", alert_name="HighCPU")
    diff_host = _inc("INC-R2", host="web-04", environment="production", alert_name="HighCPU", title="High CPU on web-04", description="High CPU on web-04.")
    res = eng.deduplicate(diff_host, candidates_override=[(base, None)], assessed_at=FIXED_NOW)
    assert res.decision == DeduplicationDecision.NOT_DUPLICATE
    assert res.candidate_summary.rejected == 1
    assert len(res.rejected_candidates) == 1
    rej = res.rejected_candidates[0]
    assert rej.incident_id == "INC-R1"
    assert rej.similarity_score is None
    assert RejectionReasonCode.RESOURCE_MISMATCH in rej.rejection_reason_codes
    assert rej.resource_compatible is False
    assert "web-03" in rej.explanation and "web-04" in rej.explanation

    # Confidence must come from evidence (not fixed 0.75!) and vary with identity completeness
    sparse = _inc("INC-S1", service="svc-a", host=None, environment=None, alert_name=None, title="Certificate expiring soon", description="")
    res_sparse = eng.deduplicate(sparse, candidates_override=[], assessed_at=FIXED_NOW)
    assert res_sparse.confidence < res.confidence
    assert res_sparse.requires_human_review is True
    assert "negative_evidence_score(" in res_sparse.confidence_basis
    assert "negative_evidence_score(" in res.confidence_basis
