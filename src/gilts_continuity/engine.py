"""Synthetic continuity-chain prototype; HMAC is demo-only, not production crypto."""
from __future__ import annotations
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import secrets
from typing import Any


def _canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class TransitionRecord:
    sequence: int
    previous_digest: str
    event_type: str
    public_identifier: str
    payload: dict[str, Any]
    record_digest: str
    signature: str


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    checked_records: int
    error: str | None = None


class ContinuityChain:
    """Append-only chain of synthetic, HMAC-authenticated identity transitions."""

    def __init__(self, secret: bytes, records: list[TransitionRecord] | None = None):
        if len(secret) < 32:
            raise ValueError("Demonstration secret must contain at least 32 bytes")
        self._secret = secret
        self.records = list(records or [])

    @classmethod
    def new_demo(cls, secret: bytes | None = None) -> "ContinuityChain":
        return cls(secret or secrets.token_bytes(32))

    def _sign(self, digest: str) -> str:
        return hmac.new(self._secret, digest.encode("ascii"), hashlib.sha256).hexdigest()

    def append(self, event_type: str, payload: dict[str, Any] | None = None) -> TransitionRecord:
        if not event_type or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        body = {
            "sequence": len(self.records),
            "previous_digest": self.records[-1].record_digest if self.records else "GENESIS",
            "event_type": event_type,
            "public_identifier": f"GILTS-{secrets.token_hex(4).upper()}",
            "payload": dict(payload or {}),
        }
        digest = _digest(body)
        record = TransitionRecord(**body, record_digest=digest, signature=self._sign(digest))
        self.records.append(record)
        return record

    def verify(self) -> VerificationResult:
        previous = "GENESIS"
        for index, record in enumerate(self.records):
            if record.sequence != index:
                return VerificationResult(False, index, "sequence mismatch")
            if record.previous_digest != previous:
                return VerificationResult(False, index, "previous digest mismatch")
            body = {
                "sequence": record.sequence,
                "previous_digest": record.previous_digest,
                "event_type": record.event_type,
                "public_identifier": record.public_identifier,
                "payload": record.payload,
            }
            digest = _digest(body)
            if not hmac.compare_digest(digest, record.record_digest):
                return VerificationResult(False, index, "record digest mismatch")
            if not hmac.compare_digest(self._sign(digest), record.signature):
                return VerificationResult(False, index, "signature mismatch")
            previous = record.record_digest
        return VerificationResult(True, len(self.records))

    def export_records(self) -> list[dict[str, Any]]:
        return [asdict(record) for record in self.records]
