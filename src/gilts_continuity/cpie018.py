"""CPIE-018 portable archival evidence bundle integrity prototype."""
from dataclasses import dataclass
import hashlib, json
from typing import Mapping
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PROTOCOL_ID = "GILTS-CPIE-018"
REQUIRED = frozenset({"evidence", "issuer_attestation", "key_status_history"})
OPTIONAL = frozenset({"timestamp_token", "witness_bundle"})
CPIE020_COMMITMENT_DOMAIN = b"GILTS-CPIE-020-ARCHIVE-COMMITMENT-v1\x00"

def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

@dataclass(frozen=True)
class ArchiveManifest:
    protocol_id: str
    version: int
    archive_id: str
    evidence_id: str
    policy_id: str
    created_at: int
    artifact_digests: tuple[tuple[str, str], ...]
    signer_key_id: str

@dataclass(frozen=True)
class ArchiveArtifact:
    role: str
    content: bytes

@dataclass(frozen=True)
class EvidenceArchive:
    manifest: ArchiveManifest
    artifacts: tuple[ArchiveArtifact, ...]
    signature: bytes

@dataclass(frozen=True)
class ArchiveVerification:
    status: str
    archive_id: str
    verified_roles: tuple[str, ...]
    missing_roles: tuple[str, ...]
    rejected_roles: tuple[str, ...]

def _transcript(m: ArchiveManifest) -> bytes:
    return _canonical({"protocol_id":m.protocol_id,"version":m.version,"archive_id":m.archive_id,
      "evidence_id":m.evidence_id,"policy_id":m.policy_id,"created_at":m.created_at,
      "artifact_digests":[[r,d] for r,d in m.artifact_digests],"signer_key_id":m.signer_key_id})

def create_evidence_archive(*, archive_id: str, evidence_id: str, policy_id: str, created_at: int,
    signer_key_id: str, private_key: Ed25519PrivateKey, evidence: bytes,
    issuer_attestation: bytes, key_status_history: bytes,
    timestamp_token: bytes|None=None, witness_bundle: bytes|None=None) -> EvidenceArchive:
    if not all(isinstance(x,str) and x.strip() for x in (archive_id,evidence_id,policy_id,signer_key_id)):
        raise ValueError("identifiers and policy must be non-empty")
    if not isinstance(created_at,int) or created_at < 0: raise ValueError("invalid created_at")
    values={"evidence":evidence,"issuer_attestation":issuer_attestation,"key_status_history":key_status_history}
    if timestamp_token is not None: values["timestamp_token"]=timestamp_token
    if witness_bundle is not None: values["witness_bundle"]=witness_bundle
    if any(not isinstance(v,bytes) for v in values.values()): raise TypeError("artifact contents must be bytes")
    artifacts=tuple(ArchiveArtifact(k,values[k]) for k in sorted(values))
    manifest=ArchiveManifest(PROTOCOL_ID,1,archive_id,evidence_id,policy_id,created_at,
        tuple((x.role,_digest(x.content)) for x in artifacts),signer_key_id)
    return EvidenceArchive(manifest,artifacts,private_key.sign(_transcript(manifest)))

def verify_evidence_archive(archive: EvidenceArchive, trusted_archive_keys: Mapping[str,bytes]) -> ArchiveVerification:
    m=archive.manifest
    empty=lambda status,missing=(),rejected=(): ArchiveVerification(status,m.archive_id,(),tuple(missing),tuple(rejected))
    if m.protocol_id != PROTOCOL_ID or m.version != 1: return empty("unsupported_archive_format")
    key=trusted_archive_keys.get(m.signer_key_id)
    if key is None: return empty("untrusted_archive_signer")
    try: Ed25519PublicKey.from_public_bytes(key).verify(archive.signature,_transcript(m))
    except Exception: return empty("invalid_archive_signature")
    declared=dict(m.artifact_digests); actual={}; rejected=set()
    for item in archive.artifacts:
        if item.role in actual or item.role not in REQUIRED|OPTIONAL: rejected.add(item.role)
        else: actual[item.role]=item.content
    missing=REQUIRED-actual.keys()
    if missing: return empty("missing_required_artifacts",sorted(missing),sorted(rejected))
    verified=[]
    for role,data in actual.items():
        if role not in declared or _digest(data)!=declared[role]: rejected.add(role)
        else: verified.append(role)
    rejected.update(set(declared)^set(actual))
    if rejected: return ArchiveVerification("artifact_integrity_failure",m.archive_id,tuple(sorted(verified)),(),tuple(sorted(rejected)))
    return ArchiveVerification("archive_integrity_verified",m.archive_id,tuple(sorted(verified)),(),())

def compute_core_archive_commitment(archive: EvidenceArchive, trusted_archive_keys: Mapping[str,bytes]) -> bytes:
    """Return CPIE-020 commitment for a verified core archive without detached attachments."""
    verification = verify_evidence_archive(archive, trusted_archive_keys)
    if verification.status != "archive_integrity_verified":
        raise ValueError("core archive integrity verification failed")
    artifact_roles = {item.role for item in archive.artifacts}
    manifest_roles = {role for role, _ in archive.manifest.artifact_digests}
    if artifact_roles != REQUIRED or manifest_roles != REQUIRED:
        raise ValueError("CPIE-020 core archive must contain exactly the three required roles")
    return hashlib.sha256(CPIE020_COMMITMENT_DOMAIN + _transcript(archive.manifest) + archive.signature).digest()
