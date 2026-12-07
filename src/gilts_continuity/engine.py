"""CPIE-001 synthetic continuity-chain prototype.

This is research software, not production identity infrastructure.
It proves continuity under a trusted enrolled Ed25519 public key; it does
not prove a key belongs to a real-world person without an external enrollment
and authorization process.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class TransitionRecord:
    sequence: int
    previous_digest: str
    event_type: str
    public_identifier: str
    payload: dict[str, Any]
    public_key_b64: str
    record_digest: str
    signature_b64: str


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    checked_records: int
    error: str | None = None


class ContinuityChain:
    """Append-only sequence of Ed25519-signed synthetic state transitions."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        records: list[TransitionRecord] | None = None,
    ):
        self._private_key = private_key
        self.records = list(records or [])

    @classmethod
    def new_demo(cls) -> "ContinuityChain":
        return cls(Ed25519PrivateKey.generate())

    @property
    def public_key_bytes(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def append(
        self, event_type: str, payload: dict[str, Any] | None = None
    ) -> TransitionRecord:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        safe_payload = dict(payload or {})
        public_key_b64 = base64.b64encode(self.public_key_bytes).decode("ascii")
        body = {
            "sequence": len(self.records),
            "previous_digest": self.records[-1].record_digest if self.records else "GENESIS",
            "event_type": event_type,
            "public_identifier": f"GILTS-{secrets.token_hex(4).upper()}",
            "payload": safe_payload,
            "public_key_b64": public_key_b64,
        }
        digest = _digest(body)
        signature = self._private_key.sign(bytes.fromhex(digest))
        record = TransitionRecord(
            **body,
            record_digest=digest,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        )
        self.records.append(record)
        return record

    def verify(
        self, trusted_public_key: bytes | None = None
    ) -> VerificationResult:
        """Verify chain integrity and signatures.

        If trusted_public_key is omitted, the first record's embedded key is
        used as a self-asserted key. That checks integrity, not real identity.
        Production callers MUST supply an independently enrolled trust anchor.
        """
        if not self.records:
            return VerificationResult(True, 0)

        expected_key = trusted_public_key
        if expected_key is None:
            try:
                expected_key = base64.b64decode(
                    self.records[0].public_key_b64, validate=True
                )
            except Exception:
                return VerificationResult(False, 0, "invalid public key encoding")

        try:
            verifier = Ed25519PublicKey.from_public_bytes(expected_key)
        except Exception:
            return VerificationResult(False, 0, "invalid trusted public key")

        previous = "GENESIS"
        for index, record in enumerate(self.records):
            if record.sequence != index:
                return VerificationResult(False, index, "sequence mismatch")
            if record.previous_digest != previous:
                return VerificationResult(False, index, "previous digest mismatch")
            try:
                embedded_key = base64.b64decode(record.public_key_b64, validate=True)
                signature = base64.b64decode(record.signature_b64, validate=True)
            except Exception:
                return VerificationResult(False, index, "invalid key or signature encoding")
            if not hmac.compare_digest(embedded_key, expected_key):
                return VerificationResult(False, index, "trusted public key mismatch")
            body = {
                "sequence": record.sequence,
                "previous_digest": record.previous_digest,
                "event_type": record.event_type,
                "public_identifier": record.public_identifier,
                "payload": record.payload,
                "public_key_b64": record.public_key_b64,
            }
            try:
                digest = _digest(body)
                if not hmac.compare_digest(digest, record.record_digest):
                    return VerificationResult(False, index, "record digest mismatch")
                verifier.verify(signature, bytes.fromhex(digest))
            except Exception:
                return VerificationResult(False, index, "signature verification failed")
            previous = record.record_digest
        return VerificationResult(True, len(self.records))

    def export_records(self) -> list[dict[str, Any]]:
        """Return JSON-serializable records for local synthetic experiments."""
        return [asdict(record) for record in self.records]
