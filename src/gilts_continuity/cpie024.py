"""CPIE-024: governance-declared witness diversity and anti-eclipse risk assessment."""
from __future__ import annotations
from dataclasses import dataclass
from collections.abc import Mapping, Sequence
from .cpie021 import ArchiveWitnessAttestation
from .cpie023 import ConsistencyProofKey, ReconciledWitnessDecision, verify_reconciled_witness_bundle

@dataclass(frozen=True)
class WitnessTrustProfile:
    witness_id: str
    organization_id: str
    administration_domain: str
    infrastructure_domain: str
    jurisdiction: str

@dataclass(frozen=True)
class WitnessDiversityPolicy:
    minimum_organizations: int = 2
    minimum_administration_domains: int = 2
    minimum_infrastructure_domains: int = 2
    minimum_jurisdictions: int = 2
    maximum_per_organization: int | None = None

@dataclass(frozen=True)
class DiversityDecision:
    accepted: bool
    status: str
    base_checkpoint_status: str
    valid_witnesses: tuple[str, ...]
    rejected_witnesses: tuple[str, ...]
    distinct_organizations: int
    distinct_administration_domains: int
    distinct_infrastructure_domains: int
    distinct_jurisdictions: int
    largest_organization_group: int
    eclipse_risk: str
    explanation: str

def assess_witness_diversity(
    attestations: Sequence[ArchiveWitnessAttestation],
    trusted_witnesses: Mapping[str, bytes],
    trusted_publishers: Mapping[str, bytes],
    trust_profiles: Mapping[str, WitnessTrustProfile],
    *,
    expected_identity_ref: str,
    expected_purpose_context: str,
    expected_archive_commitment_sha256: str,
    expected_challenge: str,
    now: int,
    required_quorum: int,
    consistency_proofs: Mapping[ConsistencyProofKey, Sequence[str]],
    policy: WitnessDiversityPolicy = WitnessDiversityPolicy(),
) -> DiversityDecision:
    """Run CPIE-023 first, then enforce declared trust-domain diversity."""
    for name in ("minimum_organizations", "minimum_administration_domains",
                 "minimum_infrastructure_domains", "minimum_jurisdictions"):
        value = getattr(policy, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    cap = policy.maximum_per_organization
    if cap is not None and (isinstance(cap, bool) or not isinstance(cap, int) or cap < 1):
        raise ValueError("maximum_per_organization must be a positive integer or None")
    base: ReconciledWitnessDecision = verify_reconciled_witness_bundle(
        attestations, trusted_witnesses, trusted_publishers,
        expected_identity_ref=expected_identity_ref,
        expected_purpose_context=expected_purpose_context,
        expected_archive_commitment_sha256=expected_archive_commitment_sha256,
        expected_challenge=expected_challenge, now=now,
        required_quorum=required_quorum, consistency_proofs=consistency_proofs,
    )
    if not base.accepted:
        return DiversityDecision(False, "base_checkpoint_verification_failed", base.status,
            base.valid_witnesses, base.rejected_witnesses, 0, 0, 0, 0, 0,
            "unassessed", base.explanation)
    missing = [wid for wid in base.valid_witnesses if wid not in trust_profiles]
    if missing:
        return DiversityDecision(False, "witness_trust_profile_missing", base.status,
            base.valid_witnesses, tuple(sorted(set(base.rejected_witnesses) | set(missing))),
            0, 0, 0, 0, 0, "unassessed",
            "Every cryptographically accepted witness requires an enrolled governance trust profile.")
    profiles = [trust_profiles[wid] for wid in base.valid_witnesses]
    for wid, profile in zip(base.valid_witnesses, profiles):
        if not isinstance(profile, WitnessTrustProfile) or profile.witness_id != wid:
            raise ValueError("trust profile identity mismatch")
        values = (profile.organization_id, profile.administration_domain,
                  profile.infrastructure_domain, profile.jurisdiction)
        if any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError("trust profile fields must be non-empty strings")
    organizations = {p.organization_id for p in profiles}
    administrations = {p.administration_domain for p in profiles}
    infrastructures = {p.infrastructure_domain for p in profiles}
    jurisdictions = {p.jurisdiction for p in profiles}
    counts = {org: sum(p.organization_id == org for p in profiles) for org in organizations}
    largest = max(counts.values(), default=0)
    diverse = (len(organizations) >= policy.minimum_organizations
        and len(administrations) >= policy.minimum_administration_domains
        and len(infrastructures) >= policy.minimum_infrastructure_domains
        and len(jurisdictions) >= policy.minimum_jurisdictions
        and (cap is None or largest <= cap))
    if not diverse:
        return DiversityDecision(False, "insufficient_witness_diversity", base.status,
            base.valid_witnesses, base.rejected_witnesses, len(organizations),
            len(administrations), len(infrastructures), len(jurisdictions), largest,
            "elevated", "The verified quorum does not meet configured trust-domain diversity thresholds.")
    return DiversityDecision(True, "declared_diversity_policy_satisfied", base.status,
        base.valid_witnesses, base.rejected_witnesses, len(organizations),
        len(administrations), len(infrastructures), len(jurisdictions), largest,
        "residual_unquantified",
        "Declared diversity thresholds passed. This does not prove independent ownership, prevent an eclipse, or establish that no conflicting view exists outside the observed set.")
