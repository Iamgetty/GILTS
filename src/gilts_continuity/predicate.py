"""Backend-neutral CPIE-006 predicate request contract.

This module validates and canonicalizes verifier requests only. It does NOT
generate, verify, or simulate a zero-knowledge proof.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Iterable

_ALLOWED_OPERATORS = frozenset({">=", ">", "<=", "<"})
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


@dataclass(frozen=True)
class PredicateRequest:
    credential_type: str
    attribute_name: str
    operator: str
    threshold: int
    verifier_id: str
    nonce_hex: str
    issued_at: int
    expires_at: int
    trusted_issuer_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.credential_type, str) or not _ID_RE.fullmatch(self.credential_type):
            raise ValueError("credential_type must be a non-empty identifier")
        if not isinstance(self.attribute_name, str) or not _NAME_RE.fullmatch(self.attribute_name):
            raise ValueError("attribute_name must be lowercase snake_case")
        if self.operator not in _ALLOWED_OPERATORS:
            raise ValueError("unsupported predicate operator")
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, int):
            raise ValueError("threshold must be an integer, not a boolean")
        if not isinstance(self.verifier_id, str) or not _ID_RE.fullmatch(self.verifier_id):
            raise ValueError("verifier_id must be a non-empty identifier")
        if not isinstance(self.nonce_hex, str):
            raise ValueError("nonce_hex must be a hexadecimal string")
        try:
            nonce = bytes.fromhex(self.nonce_hex)
        except ValueError as exc:
            raise ValueError("nonce_hex must contain valid hexadecimal") from exc
        if len(nonce) < 32:
            raise ValueError("nonce must contain at least 32 random bytes")
        if isinstance(self.issued_at, bool) or not isinstance(self.issued_at, int) or self.issued_at < 0:
            raise ValueError("issued_at must be a non-negative Unix timestamp")
        if isinstance(self.expires_at, bool) or not isinstance(self.expires_at, int):
            raise ValueError("expires_at must be an integer Unix timestamp")
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be later than issued_at")
        if not isinstance(self.trusted_issuer_ids, tuple):
            raise ValueError("trusted_issuer_ids must be a tuple")
        if len(set(self.trusted_issuer_ids)) != len(self.trusted_issuer_ids):
            raise ValueError("trusted_issuer_ids must not contain duplicates")
        for issuer_id in self.trusted_issuer_ids:
            if not isinstance(issuer_id, str) or not _ID_RE.fullmatch(issuer_id):
                raise ValueError("each trusted issuer ID must be a non-empty identifier")

    def is_valid_at(self, unix_time: int) -> bool:
        """Return whether the request is within its inclusive/exclusive time window."""
        if isinstance(unix_time, bool) or not isinstance(unix_time, int):
            raise ValueError("unix_time must be an integer")
        return self.issued_at <= unix_time < self.expires_at

    def to_dict(self) -> dict[str, object]:
        """Return the canonical public request fields."""
        return {
            "protocol_version": "CPIE-006-v0.1",
            "credential_type": self.credential_type,
            "attribute_name": self.attribute_name,
            "operator": self.operator,
            "threshold": self.threshold,
            "verifier_id": self.verifier_id,
            "nonce_hex": self.nonce_hex.lower(),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "trusted_issuer_ids": sorted(self.trusted_issuer_ids),
        }

    def canonical_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def request_digest(self) -> str:
        """Return a domain-separated request digest; this is NOT a ZK proof."""
        payload = b"GILTS-CPIE-006-REQUEST\x00" + self.canonical_json().encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def make_predicate_request(
    *,
    credential_type: str,
    attribute_name: str,
    operator: str,
    threshold: int,
    verifier_id: str,
    nonce: bytes,
    issued_at: int,
    expires_at: int,
    trusted_issuer_ids: Iterable[str] = (),
) -> PredicateRequest:
    """Build a request from raw nonce bytes, encoding the nonce as lowercase hex."""
    if not isinstance(nonce, bytes):
        raise ValueError("nonce must be bytes from a cryptographically secure RNG")
    return PredicateRequest(
        credential_type=credential_type,
        attribute_name=attribute_name,
        operator=operator,
        threshold=threshold,
        verifier_id=verifier_id,
        nonce_hex=nonce.hex(),
        issued_at=issued_at,
        expires_at=expires_at,
        trusted_issuer_ids=tuple(trusted_issuer_ids),
    )
