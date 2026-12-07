"""CPIE-002 synthetic key-evolution and witness primitives."""
from __future__ import annotations
from dataclasses import dataclass
import base64, hashlib, json
from typing import Mapping
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")

def _unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)

def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)

@dataclass(frozen=True)
class KeyRotationProof:
    identity_ref: str
    sequence: int
    previous_key_sha256: str
    old_public_key_b64: str
    new_public_key_b64: str
    old_signature_b64: str
    new_signature_b64: str

def _rotation_payload(identity_ref, sequence, previous_key_sha256, old_public_key_b64, new_public_key_b64):
    return _canonical({"protocol":"CPIE-002-KEY-ROTATION-001","identity_ref":identity_ref,"sequence":sequence,"previous_key_sha256":previous_key_sha256,"old_public_key_b64":old_public_key_b64,"new_public_key_b64":new_public_key_b64})

def create_rotation_proof(identity_ref: str, sequence: int, old_private_key: Ed25519PrivateKey, new_private_key: Ed25519PrivateKey) -> KeyRotationProof:
    if not identity_ref or sequence < 1:
        raise ValueError("identity_ref and positive sequence are required")
    old_public, new_public = _raw_public(old_private_key.public_key()), _raw_public(new_private_key.public_key())
    old_b64, new_b64 = _b64(old_public), _b64(new_public)
    fingerprint = hashlib.sha256(old_public).hexdigest()
    payload = _rotation_payload(identity_ref, sequence, fingerprint, old_b64, new_b64)
    return KeyRotationProof(identity_ref, sequence, fingerprint, old_b64, new_b64, _b64(old_private_key.sign(payload)), _b64(new_private_key.sign(payload)))

def verify_rotation_proof(proof: KeyRotationProof, currently_trusted_public_key: bytes, expected_identity_ref: str, expected_sequence: int) -> bool:
    try:
        old_public, new_public = _unb64(proof.old_public_key_b64), _unb64(proof.new_public_key_b64)
        if old_public != currently_trusted_public_key or proof.identity_ref != expected_identity_ref or proof.sequence != expected_sequence:
            return False
        if hashlib.sha256(old_public).hexdigest() != proof.previous_key_sha256:
            return False
        payload = _rotation_payload(proof.identity_ref, proof.sequence, proof.previous_key_sha256, proof.old_public_key_b64, proof.new_public_key_b64)
        Ed25519PublicKey.from_public_bytes(old_public).verify(_unb64(proof.old_signature_b64), payload)
        Ed25519PublicKey.from_public_bytes(new_public).verify(_unb64(proof.new_signature_b64), payload)
        return True
    except Exception:
        return False

@dataclass(frozen=True)
class WitnessAttestation:
    identity_ref: str
    checkpoint_size: int
    head_digest: str
    witness_id: str
    signature_b64: str

def _witness_payload(identity_ref, checkpoint_size, head_digest):
    return _canonical({"protocol":"CPIE-002-WITNESS-001","identity_ref":identity_ref,"checkpoint_size":checkpoint_size,"head_digest":head_digest})

def create_witness_attestation(identity_ref: str, checkpoint_size: int, head_digest: str, witness_id: str, witness_private_key: Ed25519PrivateKey) -> WitnessAttestation:
    if not identity_ref or not witness_id or checkpoint_size < 0 or not head_digest:
        raise ValueError("identity, witness, non-negative size and head are required")
    signature = witness_private_key.sign(_witness_payload(identity_ref, checkpoint_size, head_digest))
    return WitnessAttestation(identity_ref, checkpoint_size, head_digest, witness_id, _b64(signature))

@dataclass(frozen=True)
class QuorumResult:
    accepted: bool
    valid_witnesses: tuple[str, ...]
    rejected_witnesses: tuple[str, ...]
    required: int

def verify_witness_quorum(attestations: list[WitnessAttestation], trusted_witnesses: Mapping[str, bytes], required: int) -> QuorumResult:
    if required < 1:
        raise ValueError("required quorum must be at least one")
    if not attestations:
        return QuorumResult(False, (), (), required)
    first = attestations[0]
    valid, rejected, seen = set(), set(), set()
    for item in attestations:
        wid = item.witness_id
        if wid in seen:
            rejected.add(wid)
            valid.discard(wid)
            continue
        seen.add(wid)
        if (item.identity_ref, item.checkpoint_size, item.head_digest) != (first.identity_ref, first.checkpoint_size, first.head_digest):
            rejected.add(wid)
            continue
        public_bytes = trusted_witnesses.get(wid)
        if public_bytes is None:
            rejected.add(wid)
            continue
        try:
            Ed25519PublicKey.from_public_bytes(public_bytes).verify(_unb64(item.signature_b64), _witness_payload(item.identity_ref, item.checkpoint_size, item.head_digest))
            valid.add(wid)
        except Exception:
            rejected.add(wid)
    return QuorumResult(len(valid) >= required, tuple(sorted(valid)), tuple(sorted(rejected)), required)

def find_checkpoint_conflicts(attestations: list[WitnessAttestation]) -> dict[tuple[str, int], tuple[str, ...]]:
    heads: dict[tuple[str, int], set[str]] = {}
    for item in attestations:
        heads.setdefault((item.identity_ref, item.checkpoint_size), set()).add(item.head_digest)
    return {key: tuple(sorted(values)) for key, values in heads.items() if len(values) > 1}
