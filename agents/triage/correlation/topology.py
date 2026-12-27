"""Infrastructure topology correlation analyzer with explicit freshness (Step 1.6.1)."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Sequence

from agents.triage.correlation.enums import FreshnessState
from agents.triage.correlation.schemas import TopologyLink
from agents.triage.deduplication.enums import IdentityVerificationStatus
from agents.triage.deduplication.schemas import ResolvedIdentity
from agents.triage.deduplication.temporal import parse_utc

_STRONG_INFRA_REL_SCORES: dict[str, float] = {
    "runs_on": 0.90,
    "hosted_on": 0.90,
    "scheduled_on": 0.90,
    "belongs_to_workload": 0.90,
    "uses_database": 0.95,
    "uses_cache": 0.85,
    "uses_broker": 0.85,
    "uses_storage": 0.90,
    "uses_volume": 0.90,
    "behind_load_balancer": 0.80,
    "uses_dns": 0.80,
    "shares_network": 0.75,
}

RECOGNIZED_TOPOLOGY_TYPES: frozenset[str] = frozenset(_STRONG_INFRA_REL_SCORES.keys())

_STATUS_RANK: tuple[IdentityVerificationStatus, ...] = (
    IdentityVerificationStatus.UNKNOWN,
    IdentityVerificationStatus.INFERRED,
    IdentityVerificationStatus.REPORTED,
    IdentityVerificationStatus.VERIFIED,
)


@dataclass(frozen=True)
class TopologyAnalysis:
    score: float | None
    shared_components: tuple[str, ...]
    relationship_paths: tuple[str, ...]
    verification_status: IdentityVerificationStatus
    reliability: float
    freshness: FreshnessState
    stale: bool
    recognized_type: bool
    is_strong_anchor: bool
    explanation: str


class TopologyCorrelationAnalyzer:
    """Detects verified shared hosts, nodes, workloads, DBs, caches, brokers, storage, and LBs."""

    def __init__(
        self,
        links: Sequence[TopologyLink] = (),
        *,
        stale_days: int = 30,
        min_reliability: float = 0.60,
        reference_time: datetime | None = None,
    ) -> None:
        self._now = (reference_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
        self._stale_days = max(1, int(stale_days))
        self._min_reliability = max(0.0, min(1.0, float(min_reliability)))
        self._by_resource: dict[str, list[TopologyLink]] = {}
        self._link_count = 0
        self._overall_freshness = FreshnessState.UNKNOWN

        states: list[FreshnessState] = []
        for link in links:
            src = link.source_resource_id.strip().lower()
            tgt = link.target_resource_id.strip().lower()
            if not src or not tgt or src == tgt:
                continue
            rel_type = (link.relationship_type or "").strip().lower()
            norm = link.model_copy(
                update={
                    "source_resource_id": src,
                    "target_resource_id": tgt,
                    "relationship_type": rel_type,
                }
            )
            self._by_resource.setdefault(src, []).append(norm)
            self._by_resource.setdefault(tgt, []).append(norm)
            self._link_count += 1
            states.append(self._link_freshness(norm))

        if states:
            if any(s == FreshnessState.STALE for s in states):
                self._overall_freshness = FreshnessState.STALE
            elif all(s == FreshnessState.FRESH for s in states):
                self._overall_freshness = FreshnessState.FRESH
            else:
                self._overall_freshness = FreshnessState.UNKNOWN

    @property
    def is_empty(self) -> bool:
        return self._link_count == 0

    @property
    def link_count(self) -> int:
        return self._link_count

    @property
    def overall_freshness(self) -> FreshnessState:
        return self._overall_freshness

    def _link_freshness(self, link: TopologyLink) -> FreshnessState:
        if not link.last_verified_at:
            return FreshnessState.UNKNOWN
        lv = parse_utc(link.last_verified_at)
        if lv is None:
            return FreshnessState.UNKNOWN
        age_sec = (self._now - lv).total_seconds()
        if age_sec < -3600.0:
            return FreshnessState.UNKNOWN
        if age_sec > (self._stale_days * 86400.0):
            return FreshnessState.STALE
        return FreshnessState.FRESH

    def discover_peer_entities(self, entities: set[str]) -> list[str]:
        """Return peer resources/services connected directly or via shared component."""
        if self.is_empty or not entities:
            return []
        peers: set[str] = set()
        shared_hubs: set[str] = set()
        norm_entities = {e.strip().lower() for e in entities if e and e.strip()}
        for ent in norm_entities:
            for link in self._by_resource.get(ent, ()):
                if link.relationship_type not in RECOGNIZED_TOPOLOGY_TYPES:
                    continue
                other = link.target_resource_id if link.source_resource_id == ent else link.source_resource_id
                if other not in norm_entities:
                    peers.add(other)
                    shared_hubs.add(other)
        for hub in shared_hubs:
            for link in self._by_resource.get(hub, ()):
                if link.relationship_type not in RECOGNIZED_TOPOLOGY_TYPES:
                    continue
                other = link.target_resource_id if link.source_resource_id == hub else link.source_resource_id
                if other not in norm_entities:
                    peers.add(other)
        return sorted(peers)

    def _targets_for(self, entities: set[str]) -> dict[str, TopologyLink]:
        targets: dict[str, TopologyLink] = {}
        for entity in entities:
            for link in self._by_resource.get(entity, ()):
                other = link.target_resource_id if link.source_resource_id == entity else link.source_resource_id
                prev = targets.get(other)
                if prev is None or link.reliability > prev.reliability:
                    targets[other] = link
        return targets

    def analyze(
        self,
        current: ResolvedIdentity,
        candidate: ResolvedIdentity,
    ) -> TopologyAnalysis:
        curr_entities = {
            e.strip().lower()
            for e in (current.service_identity, current.resource_identity, current.host_identity, current.pod_identity)
            if e and e.strip()
        }
        cand_entities = {
            e.strip().lower()
            for e in (candidate.service_identity, candidate.resource_identity, candidate.host_identity, candidate.pod_identity)
            if e and e.strip()
        }

        # 1. Explicit topology links (direct or shared component)
        if not self.is_empty and curr_entities and cand_entities:
            direct_links: list[TopologyLink] = []
            for ce in curr_entities:
                for link in self._by_resource.get(ce, ()):
                    other = link.target_resource_id if link.source_resource_id == ce else link.source_resource_id
                    if other in cand_entities:
                        direct_links.append(link)
            if direct_links:
                best = max(
                    direct_links,
                    key=lambda l: (
                        l.relationship_type in RECOGNIZED_TOPOLOGY_TYPES,
                        l.verification_status == IdentityVerificationStatus.VERIFIED,
                        self._link_freshness(l) == FreshnessState.FRESH,
                        l.reliability,
                    ),
                )
                recognized = best.relationship_type in RECOGNIZED_TOPOLOGY_TYPES
                freshness = self._link_freshness(best)
                stale = freshness == FreshnessState.STALE
                base = _STRONG_INFRA_REL_SCORES[best.relationship_type] if recognized else 0.25
                fresh_mult = 1.0 if freshness == FreshnessState.FRESH else (0.70 if stale else 0.80)
                ver_mult = (
                    1.0
                    if best.verification_status == IdentityVerificationStatus.VERIFIED
                    else (0.75 if best.verification_status == IdentityVerificationStatus.REPORTED else 0.50)
                )
                eff_rel = round(best.reliability * fresh_mult * ver_mult * (1.0 if recognized else 0.5), 4)
                score = round(min(1.0, base * best.reliability * fresh_mult * ver_mult), 4)
                is_strong = bool(
                    recognized
                    and best.verification_status == IdentityVerificationStatus.VERIFIED
                    and freshness == FreshnessState.FRESH
                    and best.reliability >= self._min_reliability
                )
                return TopologyAnalysis(
                    score=score,
                    shared_components=(best.target_resource_id,),
                    relationship_paths=(
                        f"{best.source_resource_id} --{best.relationship_type}--> {best.target_resource_id}",
                    ),
                    verification_status=best.verification_status,
                    reliability=eff_rel,
                    freshness=freshness,
                    stale=stale,
                    recognized_type=recognized,
                    is_strong_anchor=is_strong,
                    explanation=(
                        f"Direct topology relationship: {best.source_resource_id} "
                        f"({best.relationship_type}) {best.target_resource_id} "
                        f"(freshness={freshness.value}, recognized={recognized})."
                    ),
                )

            targets_curr = self._targets_for(curr_entities)
            targets_cand = self._targets_for(cand_entities)
            shared_targets = sorted(targets_curr.keys() & targets_cand.keys())
            if shared_targets:
                # Prefer recognized, verified, fresh shared hubs deterministically
                shared_targets.sort(
                    key=lambda sh: (
                        not (
                            targets_curr[sh].relationship_type in RECOGNIZED_TOPOLOGY_TYPES
                            and targets_cand[sh].relationship_type in RECOGNIZED_TOPOLOGY_TYPES
                        ),
                        not (
                            targets_curr[sh].verification_status == IdentityVerificationStatus.VERIFIED
                            and targets_cand[sh].verification_status == IdentityVerificationStatus.VERIFIED
                        ),
                        sh,
                    )
                )
                shared = shared_targets[0]
                l1, l2 = targets_curr[shared], targets_cand[shared]
                f1, f2 = self._link_freshness(l1), self._link_freshness(l2)
                if f1 == FreshnessState.STALE or f2 == FreshnessState.STALE:
                    freshness = FreshnessState.STALE
                    fresh_mult = 0.70
                elif f1 == FreshnessState.FRESH and f2 == FreshnessState.FRESH:
                    freshness = FreshnessState.FRESH
                    fresh_mult = 1.0
                else:
                    freshness = FreshnessState.UNKNOWN
                    fresh_mult = 0.80
                stale = freshness == FreshnessState.STALE
                rec1 = l1.relationship_type in RECOGNIZED_TOPOLOGY_TYPES
                rec2 = l2.relationship_type in RECOGNIZED_TOPOLOGY_TYPES
                recognized = rec1 and rec2
                min_rel = min(l1.reliability, l2.reliability)
                ver = min(l1.verification_status, l2.verification_status, key=lambda s: _STATUS_RANK.index(s))
                if recognized:
                    base = min(_STRONG_INFRA_REL_SCORES[l1.relationship_type], _STRONG_INFRA_REL_SCORES[l2.relationship_type])
                else:
                    base = 0.25
                ver_mult = (
                    1.0
                    if ver == IdentityVerificationStatus.VERIFIED
                    else (0.75 if ver == IdentityVerificationStatus.REPORTED else 0.50)
                )
                eff_rel = round(min_rel * fresh_mult * ver_mult * (1.0 if recognized else 0.5), 4)
                score = round(min(1.0, base * min_rel * fresh_mult * ver_mult), 4)
                is_strong = bool(
                    recognized
                    and ver == IdentityVerificationStatus.VERIFIED
                    and freshness == FreshnessState.FRESH
                    and min_rel >= self._min_reliability
                )
                return TopologyAnalysis(
                    score=score,
                    shared_components=tuple(shared_targets[:5]),
                    relationship_paths=(
                        f"{l1.source_resource_id} --{l1.relationship_type}--> {shared} <--{l2.relationship_type}-- {l2.source_resource_id}",
                    ),
                    verification_status=ver,
                    reliability=eff_rel,
                    freshness=freshness,
                    stale=stale,
                    recognized_type=recognized,
                    is_strong_anchor=is_strong,
                    explanation=(
                        f"Incidents share infrastructure component '{shared}' "
                        f"(freshness={freshness.value}, recognized={recognized})."
                    ),
                )

        # 2. Direct identical host/node match from identity (reported/unverified unless verified)
        if (
            current.host_identity
            and candidate.host_identity
            and current.host_identity.lower() == candidate.host_identity.lower()
        ):
            host_verified = (
                current.resource_verification_status == IdentityVerificationStatus.VERIFIED
                and candidate.resource_verification_status == IdentityVerificationStatus.VERIFIED
            )
            return TopologyAnalysis(
                score=0.75,
                shared_components=(current.host_identity.lower(),),
                relationship_paths=(f"shared_host:{current.host_identity.lower()}",),
                verification_status=(
                    IdentityVerificationStatus.VERIFIED
                    if host_verified
                    else IdentityVerificationStatus.REPORTED
                ),
                reliability=0.80 if host_verified else 0.65,
                freshness=FreshnessState.UNKNOWN,
                stale=False,
                recognized_type=True,
                is_strong_anchor=False,
                explanation=f"Incidents report the same host '{current.host_identity}' (no verified topology link).",
            )

        # 3. Same cluster/region alone is weak context — NEVER a strong anchor
        if current.cluster and candidate.cluster and current.cluster == candidate.cluster:
            return TopologyAnalysis(
                score=0.30,
                shared_components=(f"cluster:{current.cluster}",),
                relationship_paths=(f"same_cluster:{current.cluster}",),
                verification_status=IdentityVerificationStatus.REPORTED,
                reliability=0.50,
                freshness=FreshnessState.UNKNOWN,
                stale=False,
                recognized_type=True,
                is_strong_anchor=False,
                explanation=f"Weak shared context: same cluster '{current.cluster}'.",
            )

        if current.region and candidate.region and current.region == candidate.region:
            return TopologyAnalysis(
                score=0.15,
                shared_components=(f"region:{current.region}",),
                relationship_paths=(f"same_region:{current.region}",),
                verification_status=IdentityVerificationStatus.REPORTED,
                reliability=0.40,
                freshness=FreshnessState.UNKNOWN,
                stale=False,
                recognized_type=True,
                is_strong_anchor=False,
                explanation=f"Weak shared context: same region '{current.region}'.",
            )

        both_known = bool(
            not self.is_empty
            and any(e in self._by_resource for e in curr_entities)
            and any(e in self._by_resource for e in cand_entities)
        )
        return TopologyAnalysis(
            score=None if self.is_empty else (0.0 if both_known else None),
            shared_components=(),
            relationship_paths=(),
            verification_status=(
                IdentityVerificationStatus.VERIFIED
                if (both_known and self._overall_freshness == FreshnessState.FRESH)
                else IdentityVerificationStatus.UNKNOWN
            ),
            reliability=0.85 if (both_known and self._overall_freshness == FreshnessState.FRESH) else 0.0,
            freshness=self._overall_freshness if both_known else FreshnessState.UNKNOWN,
            stale=False,
            recognized_type=False,
            is_strong_anchor=False,
            explanation=(
                "Infrastructure topology data is unavailable."
                if self.is_empty
                else (
                    "No shared verified infrastructure component identified between mapped resources."
                    if both_known
                    else "Entities not mapped in infrastructure topology; cannot confirm absence."
                )
            ),
        )
