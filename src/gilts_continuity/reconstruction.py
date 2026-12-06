"""CPIE-004 synthetic evidence-fragment verification and reconstruction.

This module assembles a minimum evidence view from independently signed
fragments. It does not reconstruct missing raw data or prove real-world identity.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import json
from typing import Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def digest_claim(claim: object) -> str:
    """Return a stable digest for a JSON-compatible synthetic claim."""
    return hashlib.sha256(_canonical({"claim": claim})).hexdigest()


@dataclass(frozen=True)
class EvidenceFragment:
    identity_ref: str
    identity_epoch: int
    evidence_type: str
    claim_digest: str
    issuer_id: str
    sequence: int
    issued_at: int
    expires_at: int
    signature_b64: str


@dataclass(frozen=True)
class ReconstructedClaim:
    evidence_type: str
    claim_digest: str
    issuer_ids: tuple[str, ...]
    supporting_count: int


@dataclass(frozen=True)
class ReconstructionReport:
    accepted: bool
    identity_ref: str
    identity_epoch: int
    claims: tuple[ReconstructedClaim, ...]
    missing_types: tuple[str, ...]
    conflicts: tuple[str, ...]
    rejected_fragments: tuple[str, ...]
    dissenting_types: tuple[str, ...]


def _fragment_payload(
    identity_ref: str,
    identity_epoch: int,
    evidence_type: str,
    claim_digest_value: str,
    issuer_id: str,
    sequence: int,
    issued_at: int,
    expires_at: int,
) -> bytes:
    return _canonical({
        "protocol": "CPIE-004-EVIDENCE-FRAGMENT-001",
        "identity_ref": identity_ref,
        "identity_epoch": identity_epoch,
        "evidence_type": evidence_type,
        "claim_digest": claim_digest_value,
        "issuer_id": issuer_id,
        "sequence": sequence,
        "issued_at": issued_at,
        "expires_at": expires_at,
    })


def create_evidence_fragment(
    *,
    identity_ref: str,
    identity_epoch: int,
    evidence_type: str,
    claim_digest_value: str,
    issuer_id: str,
    sequence: int,
    issued_at: int,
    expires_at: int,
    issuer_private_key: Ed25519PrivateKey,
) -> EvidenceFragment:
    if not all((identity_ref, evidence_type, claim_digest_value, issuer_id)):
        raise ValueError("identity, evidence type, claim digest and issuer are required")
    if identity_epoch < 0 or sequence < 1 or issued_at < 0 or expires_at <= issued_at:
        raise ValueError("invalid epoch, sequence or validity interval")
    payload = _fragment_payload(
        identity_ref, identity_epoch, evidence_type, claim_digest_value,
        issuer_id, sequence, issued_at, expires_at,
    )
    return EvidenceFragment(
        identity_ref, identity_epoch, evidence_type, claim_digest_value,
        issuer_id, sequence, issued_at, expires_at,
        _b64(issuer_private_key.sign(payload)),
    )


def reconstruct_evidence(
    fragments: Sequence[EvidenceFragment],
    *,
    expected_identity_ref: str,
    expected_identity_epoch: int,
    trusted_issuers: Mapping[str, bytes],
    required_quorums: Mapping[str, int],
    current_time: int,
    revoked_issuers: frozenset[str] = frozenset(),
) -> ReconstructionReport:
    """Build a minimal claim-digest view from independently trusted fragments.

    A claim is reconstructed only when one digest has the configured number
    of distinct trusted issuers. Two independently quorum-backed digests for
    one type are a conflict; the function refuses to choose a winner.
    """
    rejected: list[str] = []
    valid: dict[str, dict[str, set[str]]] = {}
    issuer_values: dict[tuple[str, str], dict[str, set[str]]] = {}

    for index, fragment in enumerate(fragments):
        label = f"{fragment.issuer_id}:{fragment.evidence_type}:{index}"
        try:
            if fragment.identity_ref != expected_identity_ref:
                rejected.append(label + ":identity")
                continue
            if fragment.identity_epoch != expected_identity_epoch:
                rejected.append(label + ":epoch")
                continue
            if fragment.issued_at > current_time or fragment.expires_at < current_time:
                rejected.append(label + ":time")
                continue
            if fragment.issuer_id in revoked_issuers:
                rejected.append(label + ":revoked")
                continue
            public_key = trusted_issuers.get(fragment.issuer_id)
            if public_key is None:
                rejected.append(label + ":untrusted")
                continue
            payload = _fragment_payload(
                fragment.identity_ref, fragment.identity_epoch,
                fragment.evidence_type, fragment.claim_digest,
                fragment.issuer_id, fragment.sequence,
                fragment.issued_at, fragment.expires_at,
            )
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                _unb64(fragment.signature_b64), payload
            )
            key = (fragment.evidence_type, fragment.issuer_id)
            issuer_values.setdefault(key, {}).setdefault(fragment.claim_digest, set()).add(label)
            valid.setdefault(fragment.evidence_type, {}).setdefault(fragment.claim_digest, set()).add(fragment.issuer_id)
        except Exception:
            rejected.append(label + ":invalid")

    # An issuer that signs contradictory values for one evidence type is
    # removed from all candidate counts for that type.
    equivocators: set[tuple[str, str]] = {
        key for key, values in issuer_values.items() if len(values) > 1
    }
    for evidence_type, digest_groups in valid.items():
        for claim_digest_value, issuer_ids in digest_groups.items():
            issuer_ids.difference_update(
                issuer_id for kind, issuer_id in equivocators if kind == evidence_type
            )

    claims: list[ReconstructedClaim] = []
    missing: list[str] = []
    conflicts: list[str] = []
    dissenting: list[str] = []

    for evidence_type, threshold in sorted(required_quorums.items()):
        if threshold < 1:
            missing.append(evidence_type)
            continue
        digest_groups = valid.get(evidence_type, {})
        qualifying = [
            (digest, issuers)
            for digest, issuers in digest_groups.items()
            if len(issuers) >= threshold
        ]
        if len(qualifying) > 1:
            conflicts.append(evidence_type)
            continue
        if not qualifying:
            missing.append(evidence_type)
            continue
        winning_digest, winning_issuers = qualifying[0]
        claims.append(ReconstructedClaim(
            evidence_type, winning_digest, tuple(sorted(winning_issuers)),
            len(winning_issuers),
        ))
        if any(
            digest != winning_digest and issuers
            for digest, issuers in digest_groups.items()
        ):
            dissenting.append(evidence_type)

    accepted = not missing and not conflicts
    return ReconstructionReport(
        accepted, expected_identity_ref, expected_identity_epoch,
        tuple(claims), tuple(missing), tuple(conflicts),
        tuple(rejected), tuple(dissenting),
    )
