"""CPIE-014 causal evidence graph for partitioned identity histories.

Events are immutable, signed commitments. Reconciliation unions authenticated
events, reports missing parents and same-domain sequence forks, and never
silently chooses a winning branch.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping, Sequence
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from .distributed import _canonical


@dataclass(frozen=True)
class CausalEvent:
    identity_ref: str
    domain_id: str
    sequence: int
    parents: tuple[str, ...]
    payload_digest: str
    key_id: str
    signature: str
    event_id: str


@dataclass(frozen=True)
class PartitionReconciliation:
    status: str
    identity_ref: str
    events: tuple[CausalEvent, ...]
    missing_parents: tuple[str, ...]
    forks: tuple[tuple[str, int, tuple[str, ...]], ...]
    concurrent_pairs: tuple[tuple[str, str], ...]
    explanation: str


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _event_payload(
    identity_ref: str, domain_id: str, sequence: int,
    parents: Sequence[str], payload_digest: str, key_id: str,
) -> bytes:
    if not identity_ref or not domain_id or not key_id:
        raise ValueError("identity_ref, domain_id and key_id are required")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("sequence must be a positive integer")
    if len(set(parents)) != len(parents) or tuple(sorted(parents)) != tuple(parents):
        raise ValueError("parents must be unique and sorted")
    if any(not isinstance(parent, str) or len(parent) != 64 for parent in parents):
        raise ValueError("parent identifiers must be 64-character digests")
    try:
        digest = bytes.fromhex(payload_digest)
    except (TypeError, ValueError):
        raise ValueError("payload_digest must be hexadecimal") from None
    if len(digest) != 32:
        raise ValueError("payload_digest must be a SHA-256 digest")
    return _canonical({
        "protocol": "GILTS-CPIE-014-CAUSAL-EVENT-001",
        "identity_ref": identity_ref,
        "domain_id": domain_id,
        "sequence": sequence,
        "parents": list(parents),
        "payload_digest": payload_digest.lower(),
        "key_id": key_id,
    })


def create_causal_event(
    *, identity_ref: str, domain_id: str, sequence: int,
    parents: Sequence[str], payload: bytes, key_id: str,
    private_key: Ed25519PrivateKey,
) -> CausalEvent:
    """Create a signed event; only a digest of payload enters the transcript."""
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    parent_tuple = tuple(sorted(parents))
    digest = hashlib.sha256(payload).hexdigest()
    transcript = _event_payload(
        identity_ref, domain_id, sequence, parent_tuple, digest, key_id,
    )
    signature = private_key.sign(transcript).hex()
    event_id = hashlib.sha256(transcript + bytes.fromhex(signature)).hexdigest()
    return CausalEvent(
        identity_ref, domain_id, sequence, parent_tuple, digest,
        key_id, signature, event_id,
    )


def verify_causal_event(
    event: CausalEvent,
    trusted_domain_keys: Mapping[tuple[str, str], bytes],
    *, expected_identity_ref: str,
) -> bool:
    if not isinstance(event, CausalEvent) or event.identity_ref != expected_identity_ref:
        return False
    public_key = trusted_domain_keys.get((event.domain_id, event.key_id))
    if public_key is None:
        return False
    try:
        transcript = _event_payload(
            event.identity_ref, event.domain_id, event.sequence,
            event.parents, event.payload_digest, event.key_id,
        )
        signature = bytes.fromhex(event.signature)
        if len(signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, transcript)
        expected_id = hashlib.sha256(transcript + signature).hexdigest()
        return expected_id == event.event_id
    except (InvalidSignature, TypeError, ValueError):
        return False


def _ancestors(event_id: str, by_id: Mapping[str, CausalEvent]) -> set[str]:
    found: set[str] = set()
    pending = list(by_id[event_id].parents)
    while pending:
        current = pending.pop()
        if current in found or current not in by_id:
            continue
        found.add(current)
        pending.extend(by_id[current].parents)
    return found


def reconcile_partition_histories(
    replicas: Sequence[Sequence[CausalEvent]],
    trusted_domain_keys: Mapping[tuple[str, str], bytes],
    *, expected_identity_ref: str,
) -> PartitionReconciliation:
    """Union verified replica events and report gaps, forks and concurrency."""
    accepted: dict[str, CausalEvent] = {}
    rejected = 0
    for replica in replicas:
        for event in replica:
            if not verify_causal_event(
                event, trusted_domain_keys,
                expected_identity_ref=expected_identity_ref,
            ):
                rejected += 1
                continue
            previous = accepted.get(event.event_id)
            if previous is not None and previous != event:
                rejected += 1
                continue
            accepted[event.event_id] = event

    by_id = accepted
    if not by_id:
        return PartitionReconciliation(
            status="insufficient_evidence",
            identity_ref=expected_identity_ref,
            events=(),
            missing_parents=(),
            forks=(),
            concurrent_pairs=(),
            explanation="No authenticated events were available for reconstruction."
            + (f" Rejected observations: {rejected}." if rejected else ""),
        )

    missing = sorted({
        parent
        for event in by_id.values()
        for parent in event.parents
        if parent not in by_id
    })

    sequences: dict[tuple[str, int], set[str]] = {}
    for event in by_id.values():
        sequences.setdefault((event.domain_id, event.sequence), set()).add(event.event_id)
    forks = tuple(
        (domain, sequence, tuple(sorted(event_ids)))
        for (domain, sequence), event_ids in sorted(sequences.items())
        if len(event_ids) > 1
    )

    ids = sorted(by_id)
    ancestors = {event_id: _ancestors(event_id, by_id) for event_id in ids}
    concurrent: list[tuple[str, str]] = []
    for i, left in enumerate(ids):
        for right in ids[i + 1:]:
            if left not in ancestors[right] and right not in ancestors[left]:
                concurrent.append((left, right))

    if missing:
        status = "incomplete_history"
        explanation = "One or more parent events are absent; preserve the partial graph and retrieve missing evidence."
    elif forks:
        status = "authenticated_domain_fork"
        explanation = "A domain has multiple valid signed events at the same sequence; no branch is selected."
    else:
        status = "reconciled_with_concurrency" if concurrent else "reconciled_linear_history"
        explanation = (
            "All events verify and all parent links resolve. Concurrent events are retained as separate branches."
            if concurrent else
            "All events verify and form a causally connected history."
        )

    return PartitionReconciliation(
        status=status,
        identity_ref=expected_identity_ref,
        events=tuple(by_id[key] for key in ids),
        missing_parents=tuple(missing),
        forks=forks,
        concurrent_pairs=tuple(concurrent),
        explanation=explanation + (f" Rejected observations: {rejected}." if rejected else ""),
    )
