"""CPIE-021: challenge-bound witness attestations for composite archives.

A witness signature binds an exact CPIE-020 archive commitment to a publisher-
signed checkpoint and a purpose-scoped identity reference. This is an
attestation, not a Merkle inclusion proof or proof that the evidence is true.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from collections.abc import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from .tree_head import SignedTreeHead, verify_signed_tree_head


_DOMAIN = b"GILTS-CPIE-021-WITNESS-ATTESTATION-v1\x00"


@dataclass(frozen=True)
class ArchiveWitnessAttestation:
    identity_ref: str
    purpose_context: str
    archive_commitment_sha256: str
    challenge: str
    issued_at: int
    expires_at: int
    witness_id: str
    tree_head: SignedTreeHead
    signature_hex: str


@dataclass(frozen=True)
class WitnessBundleDecision:
    accepted: bool
    status: str
    archive_commitment_sha256: str
    checkpoint_size: int | None
    checkpoint_root: str | None
    valid_witnesses: tuple[str, ...]
    rejected_witnesses: tuple[str, ...]
    explanation: str


def _payload(item: ArchiveWitnessAttestation) -> bytes:
    values = (
        item.identity_ref, item.purpose_context, item.archive_commitment_sha256,
        item.challenge, item.witness_id, item.tree_head.identity_ref,
        item.tree_head.root_digest, item.tree_head.key_id, item.tree_head.signature,
    )
    if any(not isinstance(value, str) or not value for value in values):
        raise ValueError("witness transcript contains an empty text field")
    if item.tree_head.identity_ref != item.identity_ref:
        raise ValueError("tree-head identity scope mismatch")
    if len(bytes.fromhex(item.archive_commitment_sha256)) != 32:
        raise ValueError("archive commitment must be a SHA-256 digest")
    if len(bytes.fromhex(item.tree_head.root_digest)) != 32:
        raise ValueError("tree-head root must be a SHA-256 digest")
    for value in (item.issued_at, item.expires_at, item.tree_head.tree_size, item.tree_head.timestamp):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("witness times and checkpoint size must be non-negative integers")
    if item.tree_head.tree_size < 1 or item.expires_at <= item.issued_at:
        raise ValueError("invalid checkpoint size or witness validity interval")
    body = {
        "protocol": "GILTS-CPIE-021-WITNESS-001",
        "identity_ref": item.identity_ref,
        "purpose_context": item.purpose_context,
        "archive_commitment_sha256": item.archive_commitment_sha256.lower(),
        "challenge": item.challenge,
        "issued_at": item.issued_at,
        "expires_at": item.expires_at,
        "witness_id": item.witness_id,
        "tree_head": {
            "identity_ref": item.tree_head.identity_ref,
            "tree_size": item.tree_head.tree_size,
            "root_digest": item.tree_head.root_digest.lower(),
            "timestamp": item.tree_head.timestamp,
            "key_id": item.tree_head.key_id,
            "signature": item.tree_head.signature,
        },
    }
    return _DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def create_archive_witness_attestation(
    *, identity_ref: str, purpose_context: str, archive_commitment_sha256: str,
    challenge: str, issued_at: int, expires_at: int, witness_id: str,
    tree_head: SignedTreeHead, private_key: Ed25519PrivateKey,
) -> ArchiveWitnessAttestation:
    unsigned = ArchiveWitnessAttestation(
        identity_ref, purpose_context, archive_commitment_sha256.lower(),
        challenge, issued_at, expires_at, witness_id, tree_head, "",
    )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    signature = private_key.sign(_payload(unsigned)).hex()
    return ArchiveWitnessAttestation(
        unsigned.identity_ref, unsigned.purpose_context,
        unsigned.archive_commitment_sha256, unsigned.challenge,
        unsigned.issued_at, unsigned.expires_at, unsigned.witness_id,
        unsigned.tree_head, signature,
    )


def verify_archive_witness_attestation(
    item: ArchiveWitnessAttestation,
    trusted_witnesses: Mapping[str, bytes],
    trusted_publishers: Mapping[str, bytes],
    *,
    expected_identity_ref: str,
    expected_purpose_context: str,
    expected_archive_commitment_sha256: str,
    expected_challenge: str,
    now: int,
) -> bool:
    """Verify one witness statement without making a quorum or checkpoint-order decision."""
    if not isinstance(item, ArchiveWitnessAttestation):
        return False
    try:
        if (
            item.identity_ref != expected_identity_ref
            or item.purpose_context != expected_purpose_context
            or item.archive_commitment_sha256.lower() != expected_archive_commitment_sha256.lower()
            or item.challenge != expected_challenge
            or item.issued_at > now or item.expires_at <= now
            or item.tree_head.timestamp > now
            or not verify_signed_tree_head(
                item.tree_head, trusted_publishers,
                expected_identity_ref=expected_identity_ref,
            )
        ):
            return False
        public = trusted_witnesses.get(item.witness_id)
        if public is None:
            return False
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(item.signature_hex), _payload(item),
        )
        return True
    except (InvalidSignature, TypeError, ValueError, AttributeError):
        return False


def verify_archive_witness_bundle(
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
) -> WitnessBundleDecision:
    """Verify a same-checkpoint quorum of fresh, challenge-bound witnesses.

    This version deliberately requires every accepted witness to attest the
    same signed tree head. It does not infer extension between different sizes.
    """
    try:
        if len(bytes.fromhex(expected_archive_commitment_sha256)) != 32:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("expected archive commitment must be SHA-256 hex")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ValueError("now must be a non-negative integer")
    if isinstance(required_quorum, bool) or not isinstance(required_quorum, int) or required_quorum < 1:
        raise ValueError("required_quorum must be a positive integer")

    valid: dict[str, ArchiveWitnessAttestation] = {}
    rejected: set[str] = set()
    seen: set[str] = set()
    duplicate = False
    for item in attestations:
        wid = getattr(item, "witness_id", "")
        if wid in seen:
            duplicate = True
            rejected.add(wid)
            valid.pop(wid, None)
            continue
        seen.add(wid)
        if verify_archive_witness_attestation(
            item, trusted_witnesses, trusted_publishers,
            expected_identity_ref=expected_identity_ref,
            expected_purpose_context=expected_purpose_context,
            expected_archive_commitment_sha256=expected_archive_commitment_sha256,
            expected_challenge=expected_challenge, now=now,
        ):
            valid[wid] = item
        else:
            rejected.add(wid)

    if duplicate:
        return WitnessBundleDecision(
            False, "duplicate_witness_id", expected_archive_commitment_sha256,
            None, None, tuple(sorted(valid)), tuple(sorted(rejected)),
            "A witness identity appeared more than once; duplicates do not increase quorum.",
        )
    if len(valid) < required_quorum:
        return WitnessBundleDecision(
            False, "insufficient_fresh_witness_quorum", expected_archive_commitment_sha256,
            None, None, tuple(sorted(valid)), tuple(sorted(rejected)),
            "Fewer than the required number of distinct trusted witnesses passed signature, scope and freshness checks.",
        )

    heads = {(x.tree_head.tree_size, x.tree_head.root_digest.lower()) for x in valid.values()}
    roots_by_size: dict[int, set[str]] = {}
    for size, root in heads:
        roots_by_size.setdefault(size, set()).add(root)
    sizes = set(roots_by_size)
    if any(len(roots) > 1 for roots in roots_by_size.values()):
        return WitnessBundleDecision(
            False, "authenticated_checkpoint_fork", expected_archive_commitment_sha256,
            None, None, tuple(sorted(valid)), tuple(sorted(rejected)),
            "Witnesses authenticated conflicting roots at the same checkpoint size; neither view is selected.",
        )
    if len(heads) != 1:
        return WitnessBundleDecision(
            False, "checkpoint_disagreement_requires_consistency",
            expected_archive_commitment_sha256, None, None,
            tuple(sorted(valid)), tuple(sorted(rejected)),
            "Witnesses attest different checkpoint heads; this version does not infer extension or select a winner.",
        )
    size, root = next(iter(heads))
    return WitnessBundleDecision(
        True, "witness_quorum_verified", expected_archive_commitment_sha256,
        size, root, tuple(sorted(valid)), tuple(sorted(rejected)),
        "A distinct-witness quorum signed the same archive commitment, purpose scope, challenge and publisher-authenticated checkpoint.",
    )
