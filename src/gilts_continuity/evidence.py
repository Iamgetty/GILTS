"""CPIE-016 purpose-scoped evidence attestations across independent domains."""
from __future__ import annotations
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .distributed import _canonical

@dataclass(frozen=True)
class EvidenceAttestation:
    linkage_ref: str
    evidence_type: str
    source_domain: str
    issuer_id: str
    key_id: str
    commitment: str
    issued_at: int
    expires_at: int
    context: str
    nonce: str
    signature: str
    evidence_id: str

@dataclass(frozen=True)
class TrustedEvidenceIssuer:
    public_key: bytes
    source_domain: str
    permitted_evidence_types: frozenset[str]

@dataclass(frozen=True)
class EvidenceCheck:
    evidence_id: str
    status: str
    evidence_type: str
    source_domain: str

@dataclass(frozen=True)
class EvidenceAssessment:
    linkage_ref: str
    status: str
    checks: tuple[EvidenceCheck, ...]
    covered_types: tuple[str, ...]
    missing_types: tuple[str, ...]
    independent_domains: tuple[str, ...]
    rejected_evidence_ids: tuple[str, ...]
    explanation: str

def _transcript(*, linkage_ref, evidence_type, source_domain, issuer_id, key_id, commitment, issued_at, expires_at, context, nonce):
    for name, value in (("linkage_ref", linkage_ref), ("evidence_type", evidence_type), ("source_domain", source_domain), ("issuer_id", issuer_id), ("key_id", key_id), ("context", context), ("nonce", nonce)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")
    try:
        raw = bytes.fromhex(commitment)
    except (TypeError, ValueError):
        raise ValueError("commitment must be a SHA-256 hexadecimal digest") from None
    if len(raw) != 32:
        raise ValueError("commitment must be a SHA-256 digest")
    if type(issued_at) is not int or type(expires_at) is not int or issued_at < 0 or expires_at <= issued_at:
        raise ValueError("timestamps must be integers with expires_at after issued_at")
    return _canonical({"protocol":"GILTS-CPIE-016-EVIDENCE-ATTESTATION-001","linkage_ref":linkage_ref,"evidence_type":evidence_type,"source_domain":source_domain,"issuer_id":issuer_id,"key_id":key_id,"commitment":commitment.lower(),"issued_at":issued_at,"expires_at":expires_at,"context":context,"nonce":nonce})

def create_evidence_attestation(*, linkage_ref, evidence_type, source_domain, issuer_id, key_id, commitment, issued_at, expires_at, context, nonce, private_key):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    transcript = _transcript(linkage_ref=linkage_ref,evidence_type=evidence_type,source_domain=source_domain,issuer_id=issuer_id,key_id=key_id,commitment=commitment,issued_at=issued_at,expires_at=expires_at,context=context,nonce=nonce)
    signature = private_key.sign(transcript).hex()
    evidence_id = hashlib.sha256(transcript + bytes.fromhex(signature)).hexdigest()
    return EvidenceAttestation(linkage_ref,evidence_type,source_domain,issuer_id,key_id,commitment.lower(),issued_at,expires_at,context,nonce,signature,evidence_id)

def verify_evidence_attestation(attestation, trusted_issuers: Mapping[tuple[str,str],TrustedEvidenceIssuer], *, expected_linkage_ref, expected_context, now):
    if not isinstance(attestation,EvidenceAttestation): return "malformed"
    if attestation.linkage_ref != expected_linkage_ref: return "linkage_scope_mismatch"
    if attestation.context != expected_context: return "context_mismatch"
    issuer=trusted_issuers.get((attestation.issuer_id,attestation.key_id))
    if issuer is None: return "unknown_issuer"
    if issuer.source_domain != attestation.source_domain or attestation.evidence_type not in issuer.permitted_evidence_types: return "issuer_scope_mismatch"
    try:
        transcript=_transcript(linkage_ref=attestation.linkage_ref,evidence_type=attestation.evidence_type,source_domain=attestation.source_domain,issuer_id=attestation.issuer_id,key_id=attestation.key_id,commitment=attestation.commitment,issued_at=attestation.issued_at,expires_at=attestation.expires_at,context=attestation.context,nonce=attestation.nonce)
        signature=bytes.fromhex(attestation.signature)
        if len(signature)!=64: return "invalid_signature"
        Ed25519PublicKey.from_public_bytes(issuer.public_key).verify(signature,transcript)
        if hashlib.sha256(transcript+signature).hexdigest()!=attestation.evidence_id: return "invalid_evidence_id"
    except (InvalidSignature,TypeError,ValueError): return "invalid_signature"
    if type(now) is not int or now<0: raise ValueError("now must be a non-negative integer")
    if attestation.issued_at>now: return "not_yet_valid"
    if attestation.expires_at<=now: return "expired"
    return "verified"

def assess_independent_evidence(attestations: Sequence[EvidenceAttestation], trusted_issuers: Mapping[tuple[str,str],TrustedEvidenceIssuer], *, expected_linkage_ref, expected_context, required_types, minimum_independent_domains=1, now):
    required=frozenset(required_types)
    if not required or any(not isinstance(x,str) or not x.strip() for x in required): raise ValueError("required_types must contain non-empty evidence type names")
    if type(minimum_independent_domains) is not int or minimum_independent_domains<1: raise ValueError("minimum_independent_domains must be a positive integer")
    checks=[]; accepted=[]; seen=set()
    for item in attestations:
        result=verify_evidence_attestation(item,trusted_issuers,expected_linkage_ref=expected_linkage_ref,expected_context=expected_context,now=now)
        if result=="verified":
            if item.evidence_id in seen: result="duplicate_delivery"
            else: seen.add(item.evidence_id); accepted.append(item)
        checks.append(EvidenceCheck(item.evidence_id if isinstance(item,EvidenceAttestation) else "<malformed>",result,item.evidence_type if isinstance(item,EvidenceAttestation) else "<unknown>",item.source_domain if isinstance(item,EvidenceAttestation) else "<unknown>"))
    covered={x.evidence_type for x in accepted}; domains={x.source_domain for x in accepted}; missing=required-covered
    if missing: status="insufficient_evidence_coverage"; explanation="Required evidence categories are missing, expired, invalid or outside the requested scope."
    elif len(domains)<minimum_independent_domains: status="insufficient_domain_diversity"; explanation="Evidence categories are covered, but the required number of distinct trusted domains is not met."
    else: status="coverage_satisfied"; explanation="Requested categories and domain count are covered; this does not prove observation truth or human identity."
    return EvidenceAssessment(expected_linkage_ref,status,tuple(checks),tuple(sorted(covered)),tuple(sorted(missing)),tuple(sorted(domains)),tuple(sorted(x.evidence_id for x in checks if x.status!="verified")),explanation)
