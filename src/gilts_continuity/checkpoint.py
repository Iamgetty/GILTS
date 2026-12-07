"""Signed continuity checkpoints and local anti-rollback guard.

This is a prototype freshness primitive, not a distributed consensus protocol.
A checkpoint's signer key must be independently trusted.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .engine import ContinuityChain


@dataclass(frozen=True)
class Checkpoint:
    protocol: str
    size: int
    head_digest: str
    public_key_b64: str
    signature_b64: str


@dataclass(frozen=True)
class CheckpointDecision:
    accepted: bool
    status: str


def _payload(protocol: str, size: int, head_digest: str, public_key_b64: str) -> bytes:
    value = {
        "protocol": protocol,
        "size": size,
        "head_digest": head_digest,
        "public_key_b64": public_key_b64,
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_checkpoint(chain: ContinuityChain) -> Checkpoint:
    """Sign the current chain length and head digest."""
    size = len(chain.records)
    head = chain.records[-1].record_digest if chain.records else "GENESIS"
    public_key_b64 = base64.b64encode(chain.public_key_bytes).decode("ascii")
    payload = _payload("CPIE-CHECKPOINT-001", size, head, public_key_b64)
    digest = hashlib.sha256(payload).digest()
    signature = chain._private_key.sign(digest)
    return Checkpoint(
        protocol="CPIE-CHECKPOINT-001",
        size=size,
        head_digest=head,
        public_key_b64=public_key_b64,
        signature_b64=base64.b64encode(signature).decode("ascii"),
    )


def verify_checkpoint(checkpoint: Checkpoint, trusted_public_key: bytes) -> bool:
    """Verify checkpoint signature and independently enrolled signer key."""
    if checkpoint.protocol != "CPIE-CHECKPOINT-001":
        return False
    try:
        embedded_key = base64.b64decode(checkpoint.public_key_b64, validate=True)
        signature = base64.b64decode(checkpoint.signature_b64, validate=True)
        if embedded_key != trusted_public_key:
            return False
        verifier = Ed25519PublicKey.from_public_bytes(trusted_public_key)
        payload = _payload(
            checkpoint.protocol,
            checkpoint.size,
            checkpoint.head_digest,
            checkpoint.public_key_b64,
        )
        verifier.verify(signature, hashlib.sha256(payload).digest())
        return True
    except Exception:
        return False


class CheckpointGuard:
    """Tracks the latest observed checkpoint to detect local rollback/forks.

    The caller must verify the checkpoint signature and the full chain extension
    before calling observe(..., extension_verified=True). Guard state itself
    must be persisted in a trusted location to survive process/device reset.
    """

    def __init__(self, size: int = 0, head_digest: str = "GENESIS"):
        self.size = size
        self.head_digest = head_digest

    def observe(
        self, checkpoint: Checkpoint, *, extension_verified: bool = False
    ) -> CheckpointDecision:
        if checkpoint.size < self.size:
            return CheckpointDecision(False, "stale_checkpoint")
        if checkpoint.size == self.size:
            if checkpoint.head_digest == self.head_digest:
                return CheckpointDecision(True, "unchanged")
            return CheckpointDecision(False, "fork_detected")
        if not extension_verified:
            return CheckpointDecision(False, "extension_not_verified")
        self.size = checkpoint.size
        self.head_digest = checkpoint.head_digest
        return CheckpointDecision(True, "advanced")
