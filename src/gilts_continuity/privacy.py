"""CPIE-005 privacy-preserving presentation primitives.

This is a narrow synthetic prototype inspired by selective-disclosure patterns.
It is not an implementation of SD-JWT, W3C BBS, or a zero-knowledge proof system.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import hmac
import json
import secrets
from typing import Mapping, Sequence

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def derive_contextual_reference(holder_secret: bytes, relying_party_id: str, scope: str = "gilts-cpie-005-v1") -> str:
    """Derive a stable pseudonymous reference scoped to one relying party."""
    if len(holder_secret) < 32:
        raise ValueError("holder_secret must contain at least 32 bytes")
    if not relying_party_id or not scope:
        raise ValueError("relying_party_id and scope are required")
    context = _canonical({"protocol": "GILTS-CPIE-005-PAIRWISE-REF", "scope": scope, "relying_party_id": relying_party_id})
    return hmac.new(holder_secret, context, hashlib.sha256).hexdigest()


def _claim_commitment(name: str, value: object, salt: bytes) -> str:
    return hashlib.sha256(b"GILTS-CPIE-005-CLAIM\x00" + _canonical({"name": name, "value": value, "salt": _b64(salt)})).hexdigest()


@dataclass(frozen=True)
class SelectiveCredential:
    commitments: tuple[tuple[str, str], ...]
    holder_public_key_b64: str
    issued_at: int
    expires_at: int
    issuer_public_key_b64: str
    signature_b64: str


@dataclass(frozen=True)
class ClaimDisclosure:
    name: str
    value: object
    salt_b64: str


@dataclass(frozen=True)
class SelectivePresentation:
    credential: SelectiveCredential
    disclosures: tuple[ClaimDisclosure, ...]
    verifier_id: str
    nonce: str
    holder_signature_b64: str


@dataclass(frozen=True)
class PresentationResult:
    accepted: bool
    disclosed_names: tuple[str, ...]
    reason: str


def _credential_payload(commitments: Sequence[tuple[str, str]], holder_public_key_b64: str, issued_at: int, expires_at: int) -> bytes:
    return _canonical({"protocol": "GILTS-CPIE-005-CREDENTIAL-001", "commitments": [list(item) for item in commitments], "holder_public_key_b64": holder_public_key_b64, "issued_at": issued_at, "expires_at": expires_at})


def issue_selective_credential(attributes: Mapping[str, object], *, holder_public_key: Ed25519PublicKey, issuer_private_key: Ed25519PrivateKey, issued_at: int, expires_at: int) -> tuple[SelectiveCredential, dict[str, str]]:
    """Issue a signed credential and return holder-held claim salts separately."""
    if not attributes or any(not isinstance(k, str) or not k for k in attributes):
        raise ValueError("attributes must contain non-empty string names")
    if issued_at < 0 or expires_at <= issued_at:
        raise ValueError("invalid credential validity interval")
    holder_public_b64 = _b64(_raw_public(holder_public_key))
    salts: dict[str, str] = {}
    commitments: list[tuple[str, str]] = []
    for name, value in sorted(attributes.items()):
        salt = secrets.token_bytes(32)
        salts[name] = _b64(salt)
        commitments.append((name, _claim_commitment(name, value, salt)))
    payload = _credential_payload(commitments, holder_public_b64, issued_at, expires_at)
    issuer_public_b64 = _b64(_raw_public(issuer_private_key.public_key()))
    credential = SelectiveCredential(tuple(commitments), holder_public_b64, issued_at, expires_at, issuer_public_b64, _b64(issuer_private_key.sign(payload)))
    return credential, salts


def _presentation_payload(credential: SelectiveCredential, disclosures: Sequence[ClaimDisclosure], verifier_id: str, nonce: str) -> bytes:
    credential_digest = hashlib.sha256(_credential_payload(credential.commitments, credential.holder_public_key_b64, credential.issued_at, credential.expires_at) + _unb64(credential.signature_b64)).hexdigest()
    return _canonical({"protocol": "GILTS-CPIE-005-PRESENTATION-001", "credential_digest": credential_digest, "disclosures": [{"name": d.name, "value": d.value, "salt_b64": d.salt_b64} for d in disclosures], "verifier_id": verifier_id, "nonce": nonce})


def create_selective_presentation(credential: SelectiveCredential, attributes: Mapping[str, object], salts: Mapping[str, str], *, reveal_names: Sequence[str], verifier_id: str, nonce: str, holder_private_key: Ed25519PrivateKey) -> SelectivePresentation:
    if not verifier_id or not nonce:
        raise ValueError("verifier_id and nonce are required")
    if len(set(reveal_names)) != len(reveal_names):
        raise ValueError("duplicate disclosure request")
    credential_names = {name for name, _ in credential.commitments}
    if any(name not in credential_names or name not in attributes or name not in salts for name in reveal_names):
        raise ValueError("requested attribute or its opening is unavailable")
    disclosures = tuple(ClaimDisclosure(name, attributes[name], salts[name]) for name in sorted(reveal_names))
    holder_pub = _b64(_raw_public(holder_private_key.public_key()))
    if not hmac.compare_digest(holder_pub, credential.holder_public_key_b64):
        raise ValueError("holder private key does not match credential")
    unsigned = _presentation_payload(credential, disclosures, verifier_id, nonce)
    return SelectivePresentation(credential, disclosures, verifier_id, nonce, _b64(holder_private_key.sign(unsigned)))


def verify_selective_presentation(presentation: SelectivePresentation, *, trusted_issuer_public_key: bytes, expected_verifier_id: str, expected_nonce: str, required_attributes: Sequence[str], current_time: int) -> PresentationResult:
    """Verify issuer credential, selective openings, audience, nonce and holder proof."""
    try:
        credential = presentation.credential
        if presentation.verifier_id != expected_verifier_id:
            return PresentationResult(False, (), "wrong_verifier")
        if not hmac.compare_digest(presentation.nonce, expected_nonce):
            return PresentationResult(False, (), "wrong_nonce")
        if current_time < credential.issued_at or current_time > credential.expires_at:
            return PresentationResult(False, (), "credential_expired_or_not_yet_valid")
        if not hmac.compare_digest(credential.issuer_public_key_b64, _b64(trusted_issuer_public_key)):
            return PresentationResult(False, (), "untrusted_issuer")
        issuer_key = Ed25519PublicKey.from_public_bytes(trusted_issuer_public_key)
        issuer_key.verify(_unb64(credential.signature_b64), _credential_payload(credential.commitments, credential.holder_public_key_b64, credential.issued_at, credential.expires_at))
        commitment_map = dict(credential.commitments)
        if len(commitment_map) != len(credential.commitments):
            return PresentationResult(False, (), "duplicate_credential_claim")
        disclosed_names = [d.name for d in presentation.disclosures]
        if len(set(disclosed_names)) != len(disclosed_names):
            return PresentationResult(False, (), "duplicate_disclosure")
        if not set(required_attributes).issubset(disclosed_names):
            return PresentationResult(False, tuple(sorted(disclosed_names)), "required_claim_missing")
        for disclosure in presentation.disclosures:
            if disclosure.name not in commitment_map:
                return PresentationResult(False, tuple(sorted(disclosed_names)), "unknown_claim")
            salt = _unb64(disclosure.salt_b64)
            if len(salt) != 32:
                return PresentationResult(False, tuple(sorted(disclosed_names)), "invalid_salt")
            if not hmac.compare_digest(commitment_map[disclosure.name], _claim_commitment(disclosure.name, disclosure.value, salt)):
                return PresentationResult(False, tuple(sorted(disclosed_names)), "claim_opening_invalid")
        holder_key = Ed25519PublicKey.from_public_bytes(_unb64(credential.holder_public_key_b64))
        holder_key.verify(_unb64(presentation.holder_signature_b64), _presentation_payload(credential, presentation.disclosures, presentation.verifier_id, presentation.nonce))
        return PresentationResult(True, tuple(sorted(disclosed_names)), "verified")
    except Exception:
        return PresentationResult(False, (), "cryptographic_validation_failed")
