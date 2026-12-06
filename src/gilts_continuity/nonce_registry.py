"""Verifier-side in-memory replay guard for CPIE-006 predicate requests.

This registry is process-local. It is not durable across restarts and must not
be used as the sole replay defense in a production verifier.
"""
from __future__ import annotations

import hashlib
from threading import Lock

from .predicate import PredicateRequest


class NonceReplayError(ValueError):
    """Raised when a verifier challenge has already been consumed."""


class NonceRegistry:
    """Atomically consume verifier-scoped request nonces in process memory."""

    def __init__(self) -> None:
        self._consumed: dict[str, int] = {}
        self._lock = Lock()

    @staticmethod
    def _key(request: PredicateRequest) -> str:
        nonce = bytes.fromhex(request.nonce_hex)
        payload = (
            b"GILTS-CPIE-006-NONCE-REGISTRY\\x00"
            + request.verifier_id.encode("utf-8")
            + b"\\x00"
            + nonce
        )
        return hashlib.sha256(payload).hexdigest()

    def consume(self, request: PredicateRequest, unix_time: int) -> None:
        """Consume a valid request nonce once; reject expiry and replay."""
        if not isinstance(request, PredicateRequest):
            raise TypeError("request must be a PredicateRequest")
        if not request.is_valid_at(unix_time):
            raise ValueError("request is outside its validity window")

        key = self._key(request)
        with self._lock:
            self._prune_locked(unix_time)
            if key in self._consumed:
                raise NonceReplayError("request nonce has already been consumed")
            self._consumed[key] = request.expires_at

    def prune(self, unix_time: int) -> int:
        """Remove expired entries and return the number removed."""
        if isinstance(unix_time, bool) or not isinstance(unix_time, int):
            raise ValueError("unix_time must be an integer")
        with self._lock:
            return self._prune_locked(unix_time)

    def _prune_locked(self, unix_time: int) -> int:
        expired = [
            key for key, expires_at in self._consumed.items()
            if expires_at <= unix_time
        ]
        for key in expired:
            del self._consumed[key]
        return len(expired)

    def __len__(self) -> int:
        with self._lock:
            return len(self._consumed)
