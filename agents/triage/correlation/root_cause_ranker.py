"""Preliminary root cause hypothesis ranker (NOT a replacement for RCA Agent)."""

from agents.triage.correlation.enums import (
    CorrelationDecision,
    RelationshipDirection,
    RelationshipType,
)
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.schemas import (
    RelationshipRecommendation,
    RootCauseCandidate,
)


class RootCauseCandidateRanker:
    """Ranks potential upstream root cause hypotheses from correlation evidence.

    Never assumes highest severity, earliest timestamp, or highest graph degree
    alone proves root cause.
    """

    def rank(
        self,
        *,
        current_incident_id: str,
        relationships: list[RelationshipRecommendation],
        policy: CorrelationPolicy,
    ) -> tuple[list[RootCauseCandidate], bool]:
        """Return (ranked_candidates, is_ambiguous)."""
        qualifying = [
            r
            for r in relationships
            if r.decision in (CorrelationDecision.CORRELATED, CorrelationDecision.POSSIBLY_CORRELATED)
        ]
        if not qualifying:
            return [], False

        w = policy.root_cause_weights
        raw_scores: dict[str, dict[str, float]] = {}
        supporting: dict[str, list[str]] = {}
        contradictory: dict[str, list[str]] = {}
        missing: dict[str, set[str]] = {}

        def _ensure(cid: str) -> dict[str, float]:
            supporting.setdefault(cid, [])
            contradictory.setdefault(cid, [])
            missing.setdefault(cid, set())
            return raw_scores.setdefault(
                cid,
                {
                    "dep": 0.0,
                    "temp": 0.0,
                    "sym": 0.0,
                    "infra": 0.0,
                    "impact": 0.0,
                    "cons": 0.0,
                    "count": 0.0,
                    "conf_sum": 0.0,
                },
            )

        for rel in qualifying:
            cand_id = rel.incident_id
            # Determine which side appears upstream on a verified dependency path
            if RelationshipType.POTENTIAL_EFFECT_OF in rel.relationship_types or rel.direction == RelationshipDirection.CANDIDATE_TO_CURRENT:
                upstream_id, downstream_id = cand_id, current_incident_id
                has_dep = rel.factor_scores.dependency is not None and rel.factor_scores.dependency > 0
            elif RelationshipType.POTENTIAL_CAUSE_OF in rel.relationship_types or rel.direction == RelationshipDirection.CURRENT_TO_CANDIDATE:
                upstream_id, downstream_id = current_incident_id, cand_id
                has_dep = rel.factor_scores.dependency is not None and rel.factor_scores.dependency > 0
            else:
                upstream_id, downstream_id = None, None
                has_dep = False

            if upstream_id and downstream_id:
                bu = _ensure(upstream_id)
                bu["count"] += 1.0
                bu["conf_sum"] += rel.confidence
                bu["dep"] = max(bu["dep"], rel.factor_scores.dependency or (0.6 if has_dep else 0.0))
                bu["sym"] = max(bu["sym"], rel.factor_scores.symptom or 0.0)
                bu["infra"] = max(bu["infra"], max(rel.factor_scores.topology or 0.0, rel.factor_scores.change_event or 0.0))
                bu["impact"] = min(1.0, bu["impact"] + 0.5)
                bu["cons"] = 1.0 if not rel.contradictory_evidence else 0.4
                if rel.temporal_difference_seconds is not None:
                    # Precedence favors upstream occurring BEFORE downstream
                    if upstream_id == cand_id:
                        bu["temp"] = max(bu["temp"], 1.0 if rel.temporal_difference_seconds < 0 else (0.6 if rel.temporal_difference_seconds == 0 else 0.2))
                    else:
                        bu["temp"] = max(bu["temp"], 1.0 if rel.temporal_difference_seconds > 0 else (0.6 if rel.temporal_difference_seconds == 0 else 0.2))
                else:
                    missing[upstream_id].add("Missing occurrence timestamp for temporal precedence.")
                supporting[upstream_id].append(
                    f"Potential upstream of {downstream_id} ({', '.join(t.value for t in rel.relationship_types)})."
                )
                for c_ev in rel.contradictory_evidence:
                    contradictory[upstream_id].append(c_ev.summary)
            else:
                # Shared infrastructure / common change event yields a resource-level hypothesis if available
                if rel.shared_components:
                    comp_id = f"resource:{rel.shared_components[0]}"
                    br = _ensure(comp_id)
                    br["count"] += 1.0
                    br["conf_sum"] += rel.confidence
                    br["infra"] = max(br["infra"], rel.factor_scores.topology or 0.0)
                    br["sym"] = max(br["sym"], rel.factor_scores.symptom or 0.0)
                    br["impact"] = min(1.0, br["impact"] + 0.5)
                    br["cons"] = 1.0 if not rel.contradictory_evidence else 0.4
                    supporting[comp_id].append(
                        f"Shared infrastructure component affecting {current_incident_id} and {cand_id}."
                    )

        ranked: list[RootCauseCandidate] = []
        for cid, bucket in raw_scores.items():
            score = (
                w.dependency_propagation * bucket["dep"]
                + w.temporal_precedence * bucket["temp"]
                + w.symptom_compatibility * bucket["sym"]
                + w.shared_infra_or_change * bucket["infra"]
                + w.downstream_impact * bucket["impact"]
                + w.evidence_consistency * bucket["cons"]
            )
            score = round(min(1.0, max(0.0, score)), 4)
            if score < 0.35:
                continue
            avg_conf = bucket["conf_sum"] / max(1.0, bucket["count"])
            conf = round(min(0.90, max(0.0, avg_conf * (0.85 if missing[cid] else 1.0))), 4)
            is_resource = cid.startswith("resource:")
            ranked.append(
                RootCauseCandidate(
                    candidate_id=cid.removeprefix("resource:") if is_resource else cid,
                    candidate_type="RESOURCE" if is_resource else "INCIDENT",
                    ranking_score=score,
                    confidence=conf,
                    supporting_evidence=supporting[cid][:5],
                    contradictory_evidence=contradictory[cid][:5],
                    explanation=(
                        f"{cid} is ranked as a potential root cause hypothesis (score={score:.2f}); "
                        "requires independent Root Cause Analysis and human verification."
                    ),
                    missing_information=sorted(missing[cid]),
                    requires_human_review=True,
                )
            )

        ranked.sort(key=lambda c: (-c.ranking_score, -c.confidence, c.candidate_id))
        ambiguous = False
        if len(ranked) >= 2:
            if (ranked[0].ranking_score - ranked[1].ranking_score) < policy.root_cause_ambiguity_margin:
                ambiguous = True
        return ranked[:5], ambiguous
