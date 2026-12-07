"""CPIE-008 witnessed checkpoint verification.

Verifies independent witness attestations against a verifier's previously
trusted checkpoint. Does not persist verifier state or provide consensus.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Mapping
from .distributed import WitnessAttestation, verify_witness_quorum

@dataclass(frozen=True)
class AnchorDecision:
    accepted: bool
    status: str
    identity_ref: str
    checkpoint_size: int
    head_digest: str
    valid_witnesses: tuple[str, ...] = ()

def _trusted_heads_by_size(attestations: list[WitnessAttestation], trusted_witnesses: Mapping[str, bytes]) -> dict[int, set[str]]:
    """Return only heads supported by at least one valid configured witness."""
    grouped: dict[tuple[int, str], list[WitnessAttestation]] = {}
    for item in attestations:
        grouped.setdefault((item.checkpoint_size, item.head_digest), []).append(item)
    trusted: dict[int, set[str]] = {}
    for (size, head), items in grouped.items():
        if verify_witness_quorum(items, trusted_witnesses, 1).accepted:
            trusted.setdefault(size, set()).add(head)
    return trusted

def verify_witnessed_checkpoint(*, identity_ref: str, checkpoint_size: int,
    head_digest: str, attestations: list[WitnessAttestation],
    trusted_witnesses: Mapping[str, bytes], required_quorum: int,
    previous_size: int, previous_head_digest: str,
    extension_verified: bool = False) -> AnchorDecision:
    """Verify a witnessed checkpoint against the verifier's trusted floor.

    Caller must validate the publisher signature and chain extension, and
    durably protect the prior trusted tuple against rollback.
    """
    if not identity_ref or not head_digest or not previous_head_digest:
        raise ValueError("identity_ref and checkpoint digests are required")
    for name, value in (("checkpoint_size", checkpoint_size), ("previous_size", previous_size)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    if isinstance(required_quorum, bool) or not isinstance(required_quorum, int) or required_quorum < 1:
        raise ValueError("required_quorum must be a positive integer")
    observed = [item for item in attestations if item.identity_ref == identity_ref]
    trusted_heads = _trusted_heads_by_size(observed, trusted_witnesses)
    if len(trusted_heads.get(checkpoint_size, set())) > 1:
        return AnchorDecision(False, "split_view_detected", identity_ref, checkpoint_size, head_digest)
    matching = [item for item in observed if item.checkpoint_size == checkpoint_size and item.head_digest == head_digest]
    quorum = verify_witness_quorum(matching, trusted_witnesses, required_quorum)
    if not quorum.accepted:
        return AnchorDecision(False, "insufficient_witness_quorum", identity_ref, checkpoint_size, head_digest, quorum.valid_witnesses)
    if checkpoint_size < previous_size:
        return AnchorDecision(False, "stale_checkpoint", identity_ref, checkpoint_size, head_digest, quorum.valid_witnesses)
    if checkpoint_size == previous_size:
        if head_digest != previous_head_digest:
            return AnchorDecision(False, "fork_detected", identity_ref, checkpoint_size, head_digest, quorum.valid_witnesses)
        return AnchorDecision(True, "unchanged", identity_ref, checkpoint_size, head_digest, quorum.valid_witnesses)
    if not extension_verified:
        return AnchorDecision(False, "extension_not_verified", identity_ref, checkpoint_size, head_digest, quorum.valid_witnesses)
    return AnchorDecision(True, "advanced", identity_ref, checkpoint_size, head_digest, quorum.valid_witnesses)


def verify_witnessed_checkpoint_with_consistency(
    *,
    identity_ref: str,
    checkpoint_size: int,
    head_digest: str,
    attestations: list[WitnessAttestation],
    trusted_witnesses: Mapping[str, bytes],
    required_quorum: int,
    previous_size: int,
    previous_head_digest: str,
    consistency_proof: list[str] | tuple[str, ...] = (),
) -> AnchorDecision:
    """Verify an actual Merkle extension proof before accepting advancement.

    For this prototype, checkpoint_size is the number of event leaves.
    The caller remains responsible for durable rollback-resistant storage of
    the previous trusted checkpoint and for authenticating tree-head envelopes.
    """
    from .merkle import verify_consistency

    if checkpoint_size > previous_size and not verify_consistency(
        previous_size, checkpoint_size, previous_head_digest,
        head_digest, consistency_proof,
    ):
        return AnchorDecision(
            False, "consistency_proof_invalid", identity_ref,
            checkpoint_size, head_digest,
        )
    return verify_witnessed_checkpoint(
        identity_ref=identity_ref,
        checkpoint_size=checkpoint_size,
        head_digest=head_digest,
        attestations=attestations,
        trusted_witnesses=trusted_witnesses,
        required_quorum=required_quorum,
        previous_size=previous_size,
        previous_head_digest=previous_head_digest,
        # Internal compatibility bridge: this is reached only after the
        # Merkle proof above has been independently verified.
        extension_verified=True,
    )


def verify_authenticated_witnessed_checkpoint(
    *,
    signed_tree_head,
    trusted_publishers: Mapping[str, bytes],
    expected_identity_ref: str,
    attestations: list[WitnessAttestation],
    trusted_witnesses: Mapping[str, bytes],
    required_quorum: int,
    previous_size: int,
    previous_head_digest: str,
    consistency_proof: list[str] | tuple[str, ...] = (),
) -> AnchorDecision:
    """Verify publisher signature, Merkle extension and witness quorum together."""
    from .tree_head import verify_signed_tree_head

    if not verify_signed_tree_head(
        signed_tree_head,
        trusted_publishers,
        expected_identity_ref=expected_identity_ref,
    ):
        identity = getattr(signed_tree_head, "identity_ref", expected_identity_ref)
        size = getattr(signed_tree_head, "tree_size", 0)
        root = getattr(signed_tree_head, "root_digest", "")
        return AnchorDecision(
            False, "publisher_signature_invalid", identity, size, root,
        )
    return verify_witnessed_checkpoint_with_consistency(
        identity_ref=signed_tree_head.identity_ref,
        checkpoint_size=signed_tree_head.tree_size,
        head_digest=signed_tree_head.root_digest,
        attestations=attestations,
        trusted_witnesses=trusted_witnesses,
        required_quorum=required_quorum,
        previous_size=previous_size,
        previous_head_digest=previous_head_digest,
        consistency_proof=consistency_proof,
    )
