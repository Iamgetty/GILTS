"""CPIE-015 claim-level conflict classification without automatic winners."""
from __future__ import annotations
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .distributed import _canonical

@dataclass(frozen=True)
class ClaimAssertion:
    identity_ref: str
    subject_ref: str
    claim_type: str
    value_digest: str
    issuer_id: str
    key_id: str
    supersedes: str | None
    correction_reason: str | None
    signature: str
    assertion_id: str

@dataclass(frozen=True)
class ClaimConflict:
    identity_ref: str
    subject_ref: str
    claim_type: str
    status: str
    assertions: tuple[ClaimAssertion, ...]
    authorized_corrections: tuple[tuple[str, str], ...]
    duplicate_groups: tuple[tuple[str, ...], ...]
    explanation: str

@dataclass(frozen=True)
class ClaimReconciliation:
    identity_ref: str
    conflicts: tuple[ClaimConflict, ...]
    rejected_assertions: tuple[str, ...]

def _transcript(identity_ref, subject_ref, claim_type, value_digest, issuer_id, key_id, supersedes, correction_reason):
    required = (identity_ref, subject_ref, claim_type, issuer_id, key_id)
    if any(not isinstance(value, str) or not value.strip() for value in required):
        raise ValueError("identity, subject, claim type, issuer and key identifiers are required")
    try:
        raw_digest = bytes.fromhex(value_digest)
    except (TypeError, ValueError):
        raise ValueError("value_digest must be a SHA-256 hexadecimal digest") from None
    if len(raw_digest) != 32:
        raise ValueError("value_digest must be a SHA-256 digest")
    if supersedes is None:
        if correction_reason is not None:
            raise ValueError("correction_reason requires an explicit supersedes reference")
    else:
        try:
            raw_target = bytes.fromhex(supersedes)
        except (TypeError, ValueError):
            raise ValueError("supersedes must be an assertion identifier") from None
        if len(raw_target) != 32 or not isinstance(correction_reason, str) or not correction_reason.strip():
            raise ValueError("corrections require a valid target and non-empty reason")
    return _canonical({
        "protocol": "GILTS-CPIE-015-CLAIM-ASSERTION-001",
        "identity_ref": identity_ref, "subject_ref": subject_ref,
        "claim_type": claim_type, "value_digest": value_digest.lower(),
        "issuer_id": issuer_id, "key_id": key_id,
        "supersedes": supersedes, "correction_reason": correction_reason,
    })

def create_claim_assertion(*, identity_ref, subject_ref, claim_type, value_digest, issuer_id, key_id, private_key, supersedes=None, correction_reason=None):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    transcript = _transcript(identity_ref, subject_ref, claim_type, value_digest, issuer_id, key_id, supersedes, correction_reason)
    signature = private_key.sign(transcript).hex()
    assertion_id = hashlib.sha256(transcript + bytes.fromhex(signature)).hexdigest()
    return ClaimAssertion(identity_ref, subject_ref, claim_type, value_digest.lower(), issuer_id, key_id, supersedes, correction_reason, signature, assertion_id)

def verify_claim_assertion(assertion, trusted_issuer_keys: Mapping[tuple[str, str], bytes], *, expected_identity_ref):
    if not isinstance(assertion, ClaimAssertion) or assertion.identity_ref != expected_identity_ref:
        return False
    public_bytes = trusted_issuer_keys.get((assertion.issuer_id, assertion.key_id))
    if public_bytes is None:
        return False
    try:
        transcript = _transcript(assertion.identity_ref, assertion.subject_ref, assertion.claim_type, assertion.value_digest, assertion.issuer_id, assertion.key_id, assertion.supersedes, assertion.correction_reason)
        signature = bytes.fromhex(assertion.signature)
        if len(signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, transcript)
        return hashlib.sha256(transcript + signature).hexdigest() == assertion.assertion_id
    except (InvalidSignature, TypeError, ValueError):
        return False

def reconcile_claims(assertions: Sequence[ClaimAssertion], trusted_issuer_keys: Mapping[tuple[str, str], bytes], correction_authorities: Mapping[str, frozenset[str] | set[str]], *, expected_identity_ref):
    """Classify claim conflicts; correction_authorities maps claim type to permitted issuer IDs."""
    groups = defaultdict(dict)
    rejected = []
    for assertion in assertions:
        if not verify_claim_assertion(assertion, trusted_issuer_keys, expected_identity_ref=expected_identity_ref):
            rejected.append(assertion.assertion_id if isinstance(assertion, ClaimAssertion) else "<malformed>")
            continue
        slot = (assertion.subject_ref, assertion.claim_type)
        previous = groups[slot].get(assertion.assertion_id)
        if previous is not None and previous != assertion:
            rejected.append(assertion.assertion_id)
            continue
        groups[slot][assertion.assertion_id] = assertion
    results = []
    for (subject_ref, claim_type), assertion_map in sorted(groups.items()):
        received = sorted(assertion_map.values(), key=lambda item: item.assertion_id)
        by_id = {item.assertion_id: item for item in received}
        corrections = []
        superseded = set()
        for item in received:
            if item.supersedes is None:
                continue
            target = by_id.get(item.supersedes)
            permitted = item.issuer_id in correction_authorities.get(claim_type, set())
            if permitted and target is not None and target.assertion_id != item.assertion_id and target.subject_ref == item.subject_ref and target.claim_type == item.claim_type:
                corrections.append((item.assertion_id, target.assertion_id))
                superseded.add(target.assertion_id)
        values = defaultdict(list)
        for item in received:
            values[item.value_digest].append(item.assertion_id)
        duplicate_groups = tuple(tuple(sorted(ids)) for ids in values.values() if len(ids) > 1)
        active = [item for item in received if item.assertion_id not in superseded]
        active_values = {item.value_digest for item in active}
        if corrections and len(active_values) == 1:
            status = "authorized_correction"
            explanation = "An enrolled authority explicitly superseded the referenced assertion; all original evidence is retained."
        elif len(active_values) == 1:
            status = "duplicate_assertion" if duplicate_groups else "single_supported_value"
            explanation = "Authenticated assertions agree on the claim value; agreement does not independently establish truth."
        else:
            issuer_values = defaultdict(set)
            for item in active:
                issuer_values[item.issuer_id].add(item.value_digest)
            fork = any(len(items) > 1 for items in issuer_values.values())
            status = "suspected_fork" if fork else "unresolved_conflict"
            explanation = ("One issuer has signed competing values without a valid authorized correction; preserve both branches for review." if fork else "Competing authenticated values remain unresolved; no timestamp, majority or sequence winner is inferred.")
        results.append(ClaimConflict(expected_identity_ref, subject_ref, claim_type, status, tuple(received), tuple(sorted(corrections)), duplicate_groups, explanation))
    return ClaimReconciliation(expected_identity_ref, tuple(results), tuple(sorted(rejected)))
