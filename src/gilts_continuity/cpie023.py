"""CPIE-023: witness checkpoint reconciliation with RFC 9162 consistency proofs.

A larger checkpoint is not accepted merely because its size is greater. Every
smaller authenticated checkpoint must be proven to be a prefix of the selected
largest checkpoint. Same-size root conflicts remain hard forks.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping, Sequence

from .cpie021 import ArchiveWitnessAttestation, verify_archive_witness_attestation
from .merkle import verify_consistency


@dataclass(frozen=True)
class ReconciledWitnessDecision:
    accepted: bool
    status: str
    archive_commitment_sha256: str
    checkpoint_size: int | None
    checkpoint_root: str | None
    valid_witnesses: tuple[str, ...]
    rejected_witnesses: tuple[str, ...]
    observed_checkpoint_sizes: tuple[int, ...]
    explanation: str


ConsistencyProofKey = tuple[int, str, int, str]


def verify_reconciled_witness_bundle(
    attestations: Sequence[ArchiveWitnessAttestation],
    trusted_witnesses: Mapping[str, bytes],
    trusted_publishers: Mapping[str, bytes],
    *,
    expected_identity_ref: str,
    expected_purpose_context: str,
    expected_archive_commitment_sha256: str,
    expected_challenge: str,
    now: int,
    required_quorum: int,
    consistency_proofs: Mapping[ConsistencyProofKey, Sequence[str]],
) -> ReconciledWitnessDecision:
    """Verify fresh witness signatures and reconcile their checkpoint heads.

    The selected target is the largest witnessed tree only after every smaller
    distinct checkpoint is proven to be an append-only prefix of that target.
    This is not a majority vote, consensus protocol or fork adjudicator.
    """
    try:
        digest = bytes.fromhex(expected_archive_commitment_sha256)
        if len(digest) != 32:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("expected archive commitment must be a SHA-256 digest")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ValueError("now must be a non-negative integer")
    if isinstance(required_quorum, bool) or not isinstance(required_quorum, int) or required_quorum < 1:
        raise ValueError("required_quorum must be a positive integer")
    if not isinstance(consistency_proofs, Mapping):
        raise TypeError("consistency_proofs must be a mapping")

    valid: dict[str, ArchiveWitnessAttestation] = {}
    rejected: set[str] = set()
    seen: set[str] = set()
    duplicate = False
    for item in attestations:
        witness_id = getattr(item, "witness_id", "")
        if not isinstance(witness_id, str) or not witness_id:
            rejected.add("<missing>")
            continue
        if witness_id in seen:
            duplicate = True
            rejected.add(witness_id)
            valid.pop(witness_id, None)
            continue
        seen.add(witness_id)
        if verify_archive_witness_attestation(
            item, trusted_witnesses, trusted_publishers,
            expected_identity_ref=expected_identity_ref,
            expected_purpose_context=expected_purpose_context,
            expected_archive_commitment_sha256=expected_archive_commitment_sha256,
            expected_challenge=expected_challenge, now=now,
        ):
            valid[witness_id] = item
        else:
            rejected.add(witness_id)

    if duplicate:
        return ReconciledWitnessDecision(
            False, "duplicate_witness_id", expected_archive_commitment_sha256,
            None, None, tuple(sorted(valid)), tuple(sorted(rejected)), (),
            "A witness identity appeared more than once; duplicates never increase quorum.",
        )
    if len(valid) < required_quorum:
        return ReconciledWitnessDecision(
            False, "insufficient_fresh_witness_quorum", expected_archive_commitment_sha256,
            None, None, tuple(sorted(valid)), tuple(sorted(rejected)), (),
            "Fewer than the required distinct trusted witnesses passed signature, scope and freshness checks.",
        )

    roots_by_size: dict[int, set[str]] = {}
    for item in valid.values():
        head = item.tree_head
        roots_by_size.setdefault(head.tree_size, set()).add(head.root_digest.lower())
    if any(len(roots) > 1 for roots in roots_by_size.values()):
        return ReconciledWitnessDecision(
            False, "authenticated_checkpoint_fork", expected_archive_commitment_sha256,
            None, None, tuple(sorted(valid)), tuple(sorted(rejected)),
            tuple(sorted(roots_by_size)),
            "Publisher-authenticated roots conflict at the same tree size; neither view is selected.",
        )

    target_size = max(roots_by_size)
    target_root = next(iter(roots_by_size[target_size]))
    for old_size in sorted(size for size in roots_by_size if size < target_size):
        old_root = next(iter(roots_by_size[old_size]))
        key = (old_size, old_root, target_size, target_root)
        proof = consistency_proofs.get(key)
        if proof is None:
            return ReconciledWitnessDecision(
                False, "checkpoint_consistency_proof_missing", expected_archive_commitment_sha256,
                None, None, tuple(sorted(valid)), tuple(sorted(rejected)),
                tuple(sorted(roots_by_size)),
                "A smaller witnessed checkpoint cannot be reconciled without a consistency proof to the target head.",
            )
        if not verify_consistency(old_size, target_size, old_root, target_root, proof):
            return ReconciledWitnessDecision(
                False, "checkpoint_consistency_proof_invalid", expected_archive_commitment_sha256,
                None, None, tuple(sorted(valid)), tuple(sorted(rejected)),
                tuple(sorted(roots_by_size)),
                "The supplied RFC 9162 proof does not establish that every smaller checkpoint is a prefix of the target.",
            )

    return ReconciledWitnessDecision(
        True, "witness_quorum_reconciled", expected_archive_commitment_sha256,
        target_size, target_root, tuple(sorted(valid)), tuple(sorted(rejected)),
        tuple(sorted(roots_by_size)),
        "A distinct-witness quorum passed signature and scope checks; every smaller authenticated checkpoint was proven consistent with the selected target.",
    )
