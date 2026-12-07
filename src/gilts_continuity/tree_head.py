"""CPIE-011 authenticated Merkle tree-head envelopes.

Uses a fixed, versioned binary transcript with explicit domain separation.
This avoids relying on an unspecified JSON serialization for signatures.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from collections.abc import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_DOMAIN = b"GILTS-CPIE-011-TREE-HEAD\x00"
_VERSION = 1
_MAX_TEXT_BYTES = 65535


@dataclass(frozen=True)
class SignedTreeHead:
    identity_ref: str
    tree_size: int
    root_digest: str
    timestamp: int
    key_id: str
    signature: str


def _text(value: str, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty string")
    encoded = value.encode("utf-8")
    if len(encoded) > _MAX_TEXT_BYTES:
        raise ValueError(f"{field} is too long")
    return encoded


def _unsigned_payload(
    identity_ref: str, tree_size: int, root_digest: str,
    timestamp: int, key_id: str,
) -> bytes:
    identity = _text(identity_ref, "identity_ref")
    key = _text(key_id, "key_id")
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or not 1 <= tree_size <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("tree_size must be a positive uint64")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or not 0 <= timestamp <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("timestamp must be a non-negative uint64")
    try:
        root = bytes.fromhex(root_digest)
    except (TypeError, ValueError) as exc:
        raise ValueError("root_digest must be 32-byte hexadecimal") from exc
    if len(root) != 32:
        raise ValueError("root_digest must be 32-byte hexadecimal")
    return (
        _DOMAIN
        + struct.pack(">B H", _VERSION, len(identity)) + identity
        + struct.pack(">Q", tree_size) + root
        + struct.pack(">Q H", timestamp, len(key)) + key
    )


def create_signed_tree_head(
    *, identity_ref: str, tree_size: int, root_digest: str,
    timestamp: int, key_id: str, private_key: Ed25519PrivateKey,
) -> SignedTreeHead:
    """Create a publisher-signed tree head using the fixed CPIE-011 transcript."""
    payload = _unsigned_payload(identity_ref, tree_size, root_digest, timestamp, key_id)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    signature = private_key.sign(payload).hex()
    return SignedTreeHead(identity_ref, tree_size, root_digest.lower(), timestamp, key_id, signature)


def verify_signed_tree_head(
    head: SignedTreeHead, trusted_publishers: Mapping[str, bytes],
    *, expected_identity_ref: str,
) -> bool:
    """Verify signature, trusted publisher key ID and expected identity scope."""
    if not isinstance(head, SignedTreeHead) or head.identity_ref != expected_identity_ref:
        return False
    public_bytes = trusted_publishers.get(head.key_id)
    if public_bytes is None:
        return False
    try:
        payload = _unsigned_payload(
            head.identity_ref, head.tree_size, head.root_digest,
            head.timestamp, head.key_id,
        )
        signature = bytes.fromhex(head.signature)
        if len(signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, payload)
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False
