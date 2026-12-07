"""CPIE-020 conservative offline composite evidence verifier.

The module deliberately accepts no caller-supplied pre-verified witness boolean.
Witness integration remains unconfirmed until a concrete verifier result can be
cryptographically bound to this archive commitment.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import Mapping, Sequence

from .cpie017 import KeyStatusEvent, verify_key_status_history
from .cpie018 import EvidenceArchive, compute_core_archive_commitment, verify_evidence_archive
from .cpie019 import validate_rfc3161_timestamp
from .evidence import EvidenceAttestation, TrustedEvidenceIssuer, verify_evidence_attestation
from .cpie021 import ArchiveWitnessAttestation, verify_archive_witness_bundle
from .cpie022 import ArchiveInclusionProof, verify_archive_inclusion_proof
from .cpie023 import verify_reconciled_witness_bundle


_ATTESTATION_FIELDS = {
    "linkage_ref", "evidence_type", "source_domain", "issuer_id", "key_id",
    "commitment", "issued_at", "expires_at", "context", "nonce", "signature", "evidence_id",
}
_EVENT_FIELDS = {
    "registry_id", "sequence", "issuer_id", "key_id", "status", "effective_at",
    "recorded_at", "previous_event_id", "signature", "event_id",
}


@dataclass(frozen=True)
class CompositePolicy:
    policy_id: str
    version: int = 1
    require_timestamp: bool = True
    require_witness: bool = False
    required_evidence_types: tuple[str, ...] = ("biological_lab",)
    required_witness_quorum: int = 2
    require_inclusion_proof: bool = True

    def __post_init__(self):
        if not isinstance(self.policy_id, str) or not self.policy_id.strip():
            raise ValueError("policy_id must be non-empty")
        if self.version != 1:
            raise ValueError("unsupported CPIE-020 policy version")
        if not self.required_evidence_types or any(not isinstance(x, str) or not x.strip() for x in self.required_evidence_types):
            raise ValueError("required_evidence_types must contain non-empty strings")
        if len(set(self.required_evidence_types)) != len(self.required_evidence_types):
            raise ValueError("required_evidence_types must be unique")
        if len(self.required_evidence_types) != 1:
            raise ValueError("version 1 supports exactly one archived issuer attestation; multi-attestation aggregation is not implemented")
        if isinstance(self.required_witness_quorum, bool) or not isinstance(self.required_witness_quorum, int) or self.required_witness_quorum < 1:
            raise ValueError("required_witness_quorum must be a positive integer")


@dataclass(frozen=True)
class ComponentResult:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class CompositeValidationReport:
    protocol_id: str
    policy_id: str
    archive_id: str
    commitment_sha256: str | None
    aggregate_status: str
    components: tuple[ComponentResult, ...]
    signing_time: int | None
    explanation: str


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _decode_json_object(raw: bytes) -> dict:
    if not isinstance(raw, bytes):
        raise ValueError("artifact must be bytes")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object)
    if not isinstance(value, dict):
        raise ValueError("artifact must encode a JSON object")
    return value


def encode_evidence_attestation(attestation: EvidenceAttestation) -> bytes:
    """Canonical CPIE-016 attestation encoding used inside CPIE-018 archives."""
    if not isinstance(attestation, EvidenceAttestation):
        raise TypeError("attestation must be EvidenceAttestation")
    value = {field: getattr(attestation, field) for field in sorted(_ATTESTATION_FIELDS)}
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def decode_evidence_attestation(raw: bytes) -> EvidenceAttestation:
    value = _decode_json_object(raw)
    if set(value) != _ATTESTATION_FIELDS:
        raise ValueError("issuer attestation schema mismatch")
    if any(not isinstance(value[k], str) for k in _ATTESTATION_FIELDS - {"issued_at", "expires_at"}):
        raise ValueError("issuer attestation string field has invalid type")
    if type(value["issued_at"]) is not int or type(value["expires_at"]) is not int:
        raise ValueError("issuer attestation timestamps must be integers")
    return EvidenceAttestation(**value)


def encode_key_status_history(events: Sequence[KeyStatusEvent]) -> bytes:
    """Canonical JSON encoding of the complete CPIE-017 signed event sequence."""
    rows = []
    for event in events:
        if not isinstance(event, KeyStatusEvent):
            raise TypeError("all key history entries must be KeyStatusEvent")
        rows.append({field: getattr(event, field) for field in sorted(_EVENT_FIELDS)})
    return json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def decode_key_status_history(raw: bytes) -> tuple[KeyStatusEvent, ...]:
    if not isinstance(raw, bytes):
        raise ValueError("key status history must be bytes")
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object)
    if not isinstance(rows, list):
        raise ValueError("key status history must be a JSON array")
    events = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != _EVENT_FIELDS:
            raise ValueError("key status event schema mismatch")
        for key in ("registry_id", "issuer_id", "key_id", "status", "signature", "event_id"):
            if not isinstance(row[key], str):
                raise ValueError("key status event string field has invalid type")
        if type(row["sequence"]) is not int or type(row["recorded_at"]) is not int:
            raise ValueError("key status event integer field has invalid type")
        if row["effective_at"] is not None and type(row["effective_at"]) is not int:
            raise ValueError("effective_at must be an integer or null")
        if row["previous_event_id"] is not None and not isinstance(row["previous_event_id"], str):
            raise ValueError("previous_event_id must be a string or null")
        events.append(KeyStatusEvent(**row))
    return tuple(events)


def _report(policy, archive, commitment, status, components, signing_time, explanation):
    return CompositeValidationReport(
        "GILTS-CPIE-020", policy.policy_id, archive.manifest.archive_id,
        commitment.hex() if commitment is not None else None, status,
        tuple(components), signing_time, explanation,
    )


async def validate_composite_evidence(
    *,
    archive: EvidenceArchive,
    policy: CompositePolicy,
    trusted_archive_keys: Mapping[str, bytes],
    timestamp_token: bytes | None,
    trusted_tsa_roots: Sequence[bytes],
    tsa_validation_time: datetime,
    archived_crls: Sequence[bytes] = (),
    archived_ocsps: Sequence[bytes] = (),
    trusted_evidence_issuers: Mapping[tuple[str, str], TrustedEvidenceIssuer],
    registry_keys: Mapping[str, bytes],
    expected_linkage_ref: str,
    expected_context: str,
    witness_attestations: Sequence[ArchiveWitnessAttestation] = (),
    trusted_witnesses: Mapping[str, bytes] | None = None,
    trusted_publishers: Mapping[str, bytes] | None = None,
    witness_identity_ref: str | None = None,
    witness_challenge: str | None = None,
    witness_now: int | None = None,
    archive_inclusion_proof: ArchiveInclusionProof | None = None,
    witness_consistency_proofs: Mapping[tuple[int, str, int, str], Sequence[str]] | None = None,
) -> CompositeValidationReport:
    """Validate core archive, detached timestamp, issuer claim and historical key state.

    The timestamp must be detached from the CPIE-018 core archive. No network
    retrieval is performed by CPIE-019. The trusted timestamp's genTime is the
    only time used for attestation and issuer-key historical evaluation.
    """
    components: list[ComponentResult] = []
    if archive.manifest.policy_id != policy.policy_id:
        return _report(policy, archive, None, "policy_rejected",
            [ComponentResult("policy", "policy_id_mismatch", "Archive policy ID does not match verifier policy.")],
            None, "Policy mismatch prevents composite validation.")
    if archive.manifest.version != 1 or policy.version != 1:
        return _report(policy, archive, None, "policy_rejected",
            [ComponentResult("policy", "unsupported_policy_or_archive_version", "Only version 1 is accepted.")],
            None, "Unsupported policy or archive version.")

    archive_result = verify_evidence_archive(archive, trusted_archive_keys)
    components.append(ComponentResult("archive", archive_result.status,
        "Archive signature and declared artifact digests were checked."))
    if archive_result.status != "archive_integrity_verified":
        return _report(policy, archive, None, "invalid", components, None,
            "Archive integrity is not established; no later component was evaluated.")
    try:
        commitment = compute_core_archive_commitment(archive, trusted_archive_keys)
    except (ValueError, TypeError):
        components.append(ComponentResult("commitment", "core_archive_rejected",
            "The archive is not an eligible three-role CPIE-020 core archive."))
        return _report(policy, archive, None, "invalid", components, None,
            "The core commitment could not be safely computed.")
    components.append(ComponentResult("commitment", "computed",
        "Domain-separated SHA-256 commitment binds canonical core manifest and exact archive signature."))

    if timestamp_token is None:
        components.append(ComponentResult("timestamp", "missing", "No detached RFC 3161 token was supplied."))
        status = "untrusted_time" if policy.require_timestamp else "incomplete"
        return _report(policy, archive, commitment, status, components, None,
            "Issuer-key history was not evaluated because no trusted signing time exists.")
    if not trusted_tsa_roots:
        components.append(ComponentResult("timestamp", "missing_trust_anchors", "Explicit TSA roots are required."))
        return _report(policy, archive, commitment, "untrusted_time", components, None,
            "Issuer-key history was not evaluated because timestamp trust is unavailable.")

    timestamp_result = await validate_rfc3161_timestamp(
        token_der=timestamp_token, expected_imprint=commitment,
        trusted_roots_der=trusted_tsa_roots, validation_time=tsa_validation_time,
        archived_crls=archived_crls, archived_ocsps=archived_ocsps,
    )
    components.append(ComponentResult("timestamp", timestamp_result.status, timestamp_result.detail))
    if timestamp_result.status != "timestamp_validated" or timestamp_result.timestamp is None:
        return _report(policy, archive, commitment, "untrusted_time", components, None,
            "Issuer-key history was not evaluated because the timestamp was not accepted.")
    signing_dt = timestamp_result.timestamp
    if signing_dt.tzinfo is None:
        components.append(ComponentResult("timestamp", "invalid_timestamp_timezone",
            "Validated timestamp did not expose a timezone-aware datetime."))
        return _report(policy, archive, commitment, "untrusted_time", components, None,
            "A timezone-aware trusted signing time is required.")
    signing_time = int(signing_dt.astimezone(timezone.utc).timestamp())

    artifact_map = {item.role: item.content for item in archive.artifacts}
    try:
        attestation = decode_evidence_attestation(artifact_map["issuer_attestation"])
    except (KeyError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        components.append(ComponentResult("issuer_attestation", "malformed", "Archived attestation is not valid canonical-schema JSON."))
        return _report(policy, archive, commitment, "invalid", components, signing_time,
            "The issuer attestation could not be decoded safely.")
    evidence_digest = hashlib.sha256(artifact_map["evidence"]).hexdigest()
    if attestation.commitment != evidence_digest:
        components.append(ComponentResult("issuer_attestation", "evidence_commitment_mismatch",
            "Attestation does not commit to the exact archived evidence bytes."))
        return _report(policy, archive, commitment, "invalid", components, signing_time,
            "The issuer's claim is not bound to the archived evidence bytes.")
    if attestation.evidence_type not in policy.required_evidence_types:
        components.append(ComponentResult("issuer_attestation", "evidence_type_not_permitted",
            "Attested evidence type is not required or accepted by this policy."))
        return _report(policy, archive, commitment, "policy_rejected", components, signing_time,
            "Evidence type is outside the selected policy.")
    attestation_status = verify_evidence_attestation(
        attestation, trusted_evidence_issuers,
        expected_linkage_ref=expected_linkage_ref,
        expected_context=expected_context, now=signing_time,
    )
    components.append(ComponentResult("issuer_attestation", attestation_status,
        "Signature, issuer scope, linkage scope, purpose context and validity at timestamped signing time were checked."))
    if attestation_status != "verified":
        aggregate = "invalid" if attestation_status in {
            "invalid_signature", "invalid_evidence_id", "linkage_scope_mismatch",
            "context_mismatch", "issuer_scope_mismatch", "unknown_issuer", "malformed",
        } else "incomplete"
        return _report(policy, archive, commitment, aggregate, components, signing_time,
            "Issuer attestation did not pass all required checks.")

    try:
        events = decode_key_status_history(artifact_map["key_status_history"])
    except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        components.append(ComponentResult("issuer_key_history", "malformed", "Archived key-status history is not valid schema JSON."))
        return _report(policy, archive, commitment, "invalid", components, signing_time,
            "Historical issuer-key state cannot be established.")
    history = verify_key_status_history(
        events, registry_keys, issuer_id=attestation.issuer_id,
        key_id=attestation.key_id, signing_time=signing_time,
    )
    components.append(ComponentResult("issuer_key_history", history.status, history.explanation))
    if history.valid_at_signing_time is not True:
        ambiguous = history.status in {"compromise_time_ambiguous", "conflicting_status_history"}
        aggregate = "historically_ambiguous" if ambiguous else (
            "invalid" if history.status in {"key_compromised_at_signing_time", "key_retired_before_signing_time",
                                            "tampered_or_incomplete_history"} else "incomplete"
        )
        return _report(policy, archive, commitment, aggregate, components, signing_time,
            "Issuer key was not established as valid at the trusted signing time.")

    witness_inputs_present = bool(witness_attestations)
    witness_configured = (
        trusted_witnesses is not None and trusted_publishers is not None
        and witness_identity_ref is not None and witness_challenge is not None
        and witness_now is not None
    )
    if policy.require_witness and (not witness_inputs_present or not witness_configured):
        components.append(ComponentResult("witness", "witness_unconfirmed",
            "Required detached witness attestations, trust registries, identity scope, challenge and verification time are all mandatory."))
        return _report(policy, archive, commitment, "witness_unconfirmed", components, signing_time,
            "Core checks passed, but the required witness inputs were absent.")
    if witness_inputs_present:
        if not witness_configured:
            components.append(ComponentResult("witness", "unverified_inputs",
                "Witness attestations were supplied without the complete trust and freshness context."))
            return _report(policy, archive, commitment, "valid_with_optional_gaps", components, signing_time,
                "Core checks passed; optional witness inputs could not be evaluated.")
        witness_args = dict(
            attestations=witness_attestations,
            trusted_witnesses=trusted_witnesses,
            trusted_publishers=trusted_publishers,
            expected_identity_ref=witness_identity_ref,
            expected_purpose_context=expected_context,
            expected_archive_commitment_sha256=commitment.hex(),
            expected_challenge=witness_challenge,
            now=witness_now,
            required_quorum=policy.required_witness_quorum,
        )
        if witness_consistency_proofs is None:
            decision = verify_archive_witness_bundle(
                witness_attestations, trusted_witnesses, trusted_publishers,
                expected_identity_ref=witness_identity_ref,
                expected_purpose_context=expected_context,
                expected_archive_commitment_sha256=commitment.hex(),
                expected_challenge=witness_challenge, now=witness_now,
                required_quorum=policy.required_witness_quorum,
            )
        else:
            decision = verify_reconciled_witness_bundle(
                **witness_args, consistency_proofs=witness_consistency_proofs,
            )
        components.append(ComponentResult("witness", decision.status, decision.explanation))
        if not decision.accepted:
            aggregate = "witness_unconfirmed" if policy.require_witness else "valid_with_optional_gaps"
            return _report(policy, archive, commitment, aggregate, components, signing_time,
                "Witness evidence did not establish the required matching checkpoint quorum.")
        if archive_inclusion_proof is None:
            status = "archive_inclusion_missing" if policy.require_inclusion_proof else "not_required"
            components.append(ComponentResult("archive_inclusion", status,
                "A Merkle inclusion proof is required to establish that the archive commitment is a leaf in the witnessed tree."
                if policy.require_inclusion_proof else "Policy does not require an archive inclusion proof."))
            if policy.require_inclusion_proof:
                aggregate = "witness_unconfirmed" if policy.require_witness else "valid_with_optional_gaps"
                return _report(policy, archive, commitment, aggregate, components, signing_time,
                    "Witness quorum passed, but archive inclusion in the witnessed tree was not established.")
        else:
            inclusion = verify_archive_inclusion_proof(
                archive_inclusion_proof,
                expected_commitment_sha256=commitment.hex(),
                expected_tree_size=decision.checkpoint_size,
                expected_tree_root=decision.checkpoint_root,
            )
            components.append(ComponentResult("archive_inclusion", inclusion.status, inclusion.explanation))
            if not inclusion.accepted:
                aggregate = "witness_unconfirmed" if policy.require_witness else "valid_with_optional_gaps"
                return _report(policy, archive, commitment, aggregate, components, signing_time,
                    "The archive commitment inclusion proof did not match the witness-authenticated checkpoint.")
    else:
        if archive_inclusion_proof is not None:
            components.append(ComponentResult("archive_inclusion", "unbound_inclusion_proof",
                "An inclusion proof without an accepted witness checkpoint is not sufficient for composite validation."))
            return _report(policy, archive, commitment, "valid_with_optional_gaps", components, signing_time,
                "An inclusion proof was supplied without an authenticated witness checkpoint.")
        components.append(ComponentResult("witness", "not_required", "No witness proof is required by this policy."))
    return _report(policy, archive, commitment, "valid",
        components, signing_time,
        "Archive, timestamp, issuer attestation, historical issuer-key status, witness quorum and policy-required archive inclusion checks passed. This does not prove the underlying observation is true.")
