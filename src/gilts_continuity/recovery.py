"""CPIE-003 synthetic threshold recovery primitives.

Recovery is deliberately separate from ordinary old-key-authorized rotation.
The verifier must maintain the current recovery epoch and trusted custodian set.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import json
from typing import Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_key_fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def _statement(
    identity_ref: str,
    recovery_epoch: int,
    previous_key_sha256: str,
    new_public_key_b64: str,
    request_id: str,
    issued_at: int,
    expires_at: int,
) -> bytes:
    value = {
        "protocol": "CPIE-003-THRESHOLD-RECOVERY-001",
        "identity_ref": identity_ref,
        "recovery_epoch": recovery_epoch,
        "previous_key_sha256": previous_key_sha256,
        "new_public_key_b64": new_public_key_b64,
        "request_id": request_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class RecoveryApproval:
    custodian_id: str
    signature_b64: str


@dataclass(frozen=True)
class RecoveryCertificate:
    identity_ref: str
    recovery_epoch: int
    previous_key_sha256: str
    new_public_key_b64: str
    request_id: str
    issued_at: int
    expires_at: int
    approvals: tuple[RecoveryApproval, ...]
    new_key_possession_signature_b64: str


def create_recovery_approval(
    *,
    identity_ref: str,
    recovery_epoch: int,
    previous_key_sha256: str,
    new_public_key: bytes,
    request_id: str,
    issued_at: int,
    expires_at: int,
    custodian_id: str,
    custodian_private_key: Ed25519PrivateKey,
) -> RecoveryApproval:
    if not identity_ref or not request_id or not custodian_id:
        raise ValueError("identity_ref, request_id and custodian_id are required")
    if recovery_epoch < 1 or issued_at < 0 or expires_at <= issued_at:
        raise ValueError("invalid epoch or recovery validity interval")
    new_b64 = _b64(new_public_key)
    payload = _statement(
        identity_ref, recovery_epoch, previous_key_sha256, new_b64,
        request_id, issued_at, expires_at,
    )
    return RecoveryApproval(custodian_id, _b64(custodian_private_key.sign(payload)))


def create_recovery_certificate(
    *,
    identity_ref: str,
    recovery_epoch: int,
    previous_key_sha256: str,
    new_public_key: bytes,
    request_id: str,
    issued_at: int,
    expires_at: int,
    approvals: tuple[RecoveryApproval, ...],
    new_private_key: Ed25519PrivateKey,
) -> RecoveryCertificate:
    if _raw_public(new_private_key.public_key()) != new_public_key:
        raise ValueError("new private key does not match new public key")
    new_b64 = _b64(new_public_key)
    payload = _statement(
        identity_ref, recovery_epoch, previous_key_sha256, new_b64,
        request_id, issued_at, expires_at,
    )
    return RecoveryCertificate(
        identity_ref, recovery_epoch, previous_key_sha256, new_b64,
        request_id, issued_at, expires_at, tuple(approvals),
        _b64(new_private_key.sign(payload)),
    )


def verify_recovery_certificate(
    certificate: RecoveryCertificate,
    *,
    expected_identity_ref: str,
    expected_recovery_epoch: int,
    expected_previous_key_sha256: str,
    trusted_custodians: Mapping[str, bytes],
    required_approvals: int,
    current_time: int,
) -> bool:
    """Verify recovery without requiring the old private key.

    The caller must persist/advance the recovery epoch atomically after acceptance.
    """
    try:
        if required_approvals < 1:
            return False
        if certificate.identity_ref != expected_identity_ref:
            return False
        if certificate.recovery_epoch != expected_recovery_epoch:
            return False
        if certificate.previous_key_sha256 != expected_previous_key_sha256:
            return False
        if not certificate.request_id:
            return False
        if certificate.issued_at < 0 or certificate.expires_at <= certificate.issued_at:
            return False
        if current_time < certificate.issued_at or current_time > certificate.expires_at:
            return False

        payload = _statement(
            certificate.identity_ref, certificate.recovery_epoch,
            certificate.previous_key_sha256, certificate.new_public_key_b64,
            certificate.request_id, certificate.issued_at, certificate.expires_at,
        )
        new_public = _unb64(certificate.new_public_key_b64)
        Ed25519PublicKey.from_public_bytes(new_public).verify(
            _unb64(certificate.new_key_possession_signature_b64), payload
        )

        seen: set[str] = set()
        valid = 0
        for approval in certificate.approvals:
            if approval.custodian_id in seen:
                return False
            seen.add(approval.custodian_id)
            custodian_public = trusted_custodians.get(approval.custodian_id)
            if custodian_public is None:
                continue
            try:
                Ed25519PublicKey.from_public_bytes(custodian_public).verify(
                    _unb64(approval.signature_b64), payload
                )
                valid += 1
            except Exception:
                continue
        return valid >= required_approvals
    except Exception:
        return False
