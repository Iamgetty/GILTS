"""CPIE-013 authenticated cross-domain checkpoint gossip and reconciliation.

This module compares signed tree heads exchanged by explicitly trusted gossip
peers. It preserves conflicting observations and never selects a winner by size,
network population, timestamp, or majority.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from .distributed import _canonical
from .merkle import verify_consistency
from .tree_head import SignedTreeHead, verify_signed_tree_head


@dataclass(frozen=True)
class GossipObservation:
    peer_id: str
    challenge: str
    head: SignedTreeHead
    signature: str


@dataclass(frozen=True)
class ReconciliationDecision:
    status: str
    identity_ref: str
    observations: tuple[SignedTreeHead, ...]
    explanation: str


def _observation_payload(peer_id: str, challenge: str, head: SignedTreeHead) -> bytes:
    if not peer_id or not challenge:
        raise ValueError("peer_id and challenge are required")
    return _canonical({
        "protocol": "GILTS-CPIE-013-GOSSIP-001",
        "peer_id": peer_id,
        "challenge": challenge,
        "head": {
            "identity_ref": head.identity_ref,
            "tree_size": head.tree_size,
            "root_digest": head.root_digest.lower(),
            "timestamp": head.timestamp,
            "key_id": head.key_id,
            "signature": head.signature,
        },
    })


def create_gossip_observation(
    *, peer_id: str, challenge: str, head: SignedTreeHead,
    private_key: Ed25519PrivateKey,
) -> GossipObservation:
    """Sign a peer's fresh, challenge-bound observation of a publisher head."""
    payload = _observation_payload(peer_id, challenge, head)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    return GossipObservation(peer_id, challenge, head, private_key.sign(payload).hex())


def verify_gossip_observation(
    observation: GossipObservation,
    trusted_gossip_peers: Mapping[str, bytes],
    trusted_publishers: Mapping[str, bytes],
    *, expected_identity_ref: str, expected_challenge: str,
) -> bool:
    """Verify peer signature, challenge, identity scope and publisher signature."""
    if not isinstance(observation, GossipObservation):
        return False
    if observation.challenge != expected_challenge:
        return False
    if observation.head.identity_ref != expected_identity_ref:
        return False
    peer_key = trusted_gossip_peers.get(observation.peer_id)
    if peer_key is None:
        return False
    if not verify_signed_tree_head(
        observation.head, trusted_publishers,
        expected_identity_ref=expected_identity_ref,
    ):
        return False
    try:
        signature = bytes.fromhex(observation.signature)
        if len(signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(peer_key).verify(
            signature,
            _observation_payload(observation.peer_id, observation.challenge, observation.head),
        )
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False


def reconcile_observations(
    observations: Sequence[GossipObservation],
    trusted_gossip_peers: Mapping[str, bytes],
    trusted_publishers: Mapping[str, bytes],
    *, expected_identity_ref: str, expected_challenge: str,
    consistency_proof: Sequence[str] | None = None,
) -> ReconciliationDecision:
    """Compare two or more authenticated observations without choosing a winner."""
    valid = [
        item for item in observations
        if verify_gossip_observation(
            item, trusted_gossip_peers, trusted_publishers,
            expected_identity_ref=expected_identity_ref,
            expected_challenge=expected_challenge,
        )
    ]
    heads = tuple(item.head for item in valid)
    if len(valid) < 2:
        return ReconciliationDecision(
            "insufficient_evidence", expected_identity_ref, heads,
            "At least two authenticated observations are required.",
        )
    # Distinct peers are required; duplicated reports do not create independent views.
    if len({item.peer_id for item in valid}) < 2:
        return ReconciliationDecision(
            "insufficient_evidence", expected_identity_ref, heads,
            "Observations came from fewer than two distinct trusted peers.",
        )
    unique = {(h.tree_size, h.root_digest.lower()) for h in heads}
    sizes = {h.tree_size for h in heads}
    if len(sizes) == 1 and len({root for _, root in unique}) > 1:
        return ReconciliationDecision(
            "authenticated_fork", expected_identity_ref, heads,
            "Trusted peers report different publisher-signed roots at the same tree size; both views are retained.",
        )
    if len(unique) == 1:
        return ReconciliationDecision(
            "same_authenticated_head", expected_identity_ref, heads,
            "Peers report the same authenticated checkpoint.",
        )
    roots_by_size: dict[int, set[str]] = {}
    for head in heads:
        roots_by_size.setdefault(head.tree_size, set()).add(head.root_digest.lower())
    if any(len(roots) > 1 for roots in roots_by_size.values()):
        return ReconciliationDecision(
            "authenticated_fork", expected_identity_ref, heads,
            "At least one checkpoint size contains conflicting publisher-signed roots; all observed views are retained.",
        )
    if len(sizes) > 2:
        return ReconciliationDecision(
            "insufficient_evidence", expected_identity_ref, heads,
            "More than two checkpoint sizes require pairwise consistency proofs; no ordering is inferred.",
        )
    older_size = min(sizes)
    newer_size = max(sizes)
    older_roots = {h.root_digest.lower() for h in heads if h.tree_size == older_size}
    newer_roots = {h.root_digest.lower() for h in heads if h.tree_size == newer_size}
    if len(older_roots) != 1 or len(newer_roots) != 1:
        return ReconciliationDecision(
            "authenticated_fork", expected_identity_ref, heads,
            "At least one checkpoint size contains conflicting authenticated roots.",
        )
    if consistency_proof is None:
        return ReconciliationDecision(
            "insufficient_evidence", expected_identity_ref, heads,
            "Different checkpoint sizes require a Merkle consistency proof before histories can be reconciled.",
        )
    consistent = verify_consistency(
        older_size, newer_size, next(iter(older_roots)),
        next(iter(newer_roots)), consistency_proof,
    )
    if consistent:
        return ReconciliationDecision(
            "same_history_extended", expected_identity_ref, heads,
            "The newer checkpoint cryptographically extends the older checkpoint.",
        )
    return ReconciliationDecision(
        "inconsistent_history", expected_identity_ref, heads,
        "The supplied consistency proof does not establish an append-only extension; neither view is selected.",
    )
