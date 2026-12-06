"""CPIE-008 witnessed checkpoint verification.

Verifies independent witness attestations against a verifier's previously
trusted checkpoint. Does not persist verifier state or provide consensus.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Mapping
from .distributed import WitnessAttestation, find_checkpoint_conflicts, verify_witness_quorum

@dataclass(frozen=True)
class AnchorDecision:
    accepted: bool
    status: str
    identity_ref: str
    checkpoint_size: int
    head_digest: str
    valid_witnesses: tuple[str, ...] = ()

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
    conflicts = find_checkpoint_conflicts(observed)
    if (identity_ref, checkpoint_size) in conflicts:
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
