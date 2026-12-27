"""Evidence-based potential cascading failure detector (Step 1.6)."""

import hashlib

from agents.triage.correlation.enums import (
    CorrelationDecision,
    RelationshipDirection,
    RelationshipType,
)
from agents.triage.correlation.schemas import CascadeAnalysis, RelationshipRecommendation


class CascadingFailureDetector:
    """Detects cycle-safe potential cascade chains backed by dependency paths."""

    def detect(
        self,
        *,
        current_incident_id: str,
        current_occurred_at: str | None,
        relationships: list[RelationshipRecommendation],
        candidate_timestamps: dict[str, str | None],
    ) -> CascadeAnalysis:
        cascade_rels = [
            r
            for r in relationships
            if r.decision in (CorrelationDecision.CORRELATED, CorrelationDecision.POSSIBLY_CORRELATED)
            and r.dependency_path
            and (
                RelationshipType.SERVICE_DEPENDENCY in r.relationship_types
                or RelationshipType.SHARED_INFRASTRUCTURE in r.relationship_types
            )
            and (
                RelationshipType.POTENTIAL_CAUSE_OF in r.relationship_types
                or RelationshipType.POTENTIAL_EFFECT_OF in r.relationship_types
            )
        ]

        if not cascade_rels:
            return CascadeAnalysis(
                potential_cascade_detected=False,
                cascade_id=None,
                members=[],
                propagation_direction=None,
                propagation_paths=[],
                timeline=[],
                supporting_evidence=[],
                contradictory_evidence=[],
                confidence=None,
                missing_information=[],
                requires_human_review=False,
            )

        members = sorted({current_incident_id, *(r.incident_id for r in cascade_rels)})
        paths: list[list[str]] = []
        seen_paths: set[tuple[str, ...]] = set()
        supporting: list[str] = []
        contradictory: list[str] = []
        missing: list[str] = []
        upstream_count = 0
        downstream_count = 0

        for rel in cascade_rels:
            if rel.dependency_path:
                # Reverse dependency path = potential failure propagation path
                prop = list(reversed(rel.dependency_path))
                key = tuple(prop)
                if key not in seen_paths:
                    seen_paths.add(key)
                    paths.append(prop)
            if rel.direction == RelationshipDirection.CANDIDATE_TO_CURRENT:
                upstream_count += 1
            elif rel.direction == RelationshipDirection.CURRENT_TO_CANDIDATE:
                downstream_count += 1
            if rel.temporal_difference_seconds is None:
                missing.append(f"Missing occurrence timestamp for {rel.incident_id}.")
            supporting.append(
                f"{rel.incident_id}: {rel.direction.value} via {', '.join(rel.dependency_path)} (score={rel.correlation_score:.2f})."
            )
            for c_ev in rel.contradictory_evidence:
                contradictory.append(c_ev.summary)

        timeline = []
        for mid in members:
            ts = current_occurred_at if mid == current_incident_id else candidate_timestamps.get(mid)
            timeline.append({"incident_id": mid, "occurred_at": ts})
        timeline.sort(key=lambda item: (item["occurred_at"] or "9999", item["incident_id"] or ""))

        avg_conf = sum(r.confidence for r in cascade_rels) / len(cascade_rels)
        if missing:
            avg_conf *= 0.85
        cascade_conf = round(min(1.0, max(0.0, avg_conf)), 4)

        sig = hashlib.sha256("|".join(members).encode("utf-8")).hexdigest()[:12]
        direction = (
            "BIDIRECTIONAL_CHAIN"
            if upstream_count and downstream_count
            else ("UPSTREAM_TO_CURRENT" if upstream_count else "CURRENT_TO_DOWNSTREAM")
        )

        return CascadeAnalysis(
            potential_cascade_detected=True,
            cascade_id=f"CAS-{sig}",
            members=members,
            propagation_direction=direction,
            propagation_paths=paths[:10],
            timeline=timeline,
            supporting_evidence=supporting[:10],
            contradictory_evidence=contradictory[:10],
            confidence=cascade_conf,
            missing_information=sorted(set(missing)),
            requires_human_review=True,
        )
