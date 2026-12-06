"""GILTS synthetic identity continuity research prototype."""
from .engine import ContinuityChain, TransitionRecord, VerificationResult
from .checkpoint import Checkpoint, CheckpointDecision, CheckpointGuard, create_checkpoint, verify_checkpoint
from .distributed import (
    KeyRotationProof, WitnessAttestation, QuorumResult,
    create_rotation_proof, verify_rotation_proof,
    create_witness_attestation, verify_witness_quorum,
    find_checkpoint_conflicts,
)

__all__ = [
    "ContinuityChain", "TransitionRecord", "VerificationResult",
    "Checkpoint", "CheckpointDecision", "CheckpointGuard",
    "create_checkpoint", "verify_checkpoint",
    "KeyRotationProof", "WitnessAttestation", "QuorumResult",
    "create_rotation_proof", "verify_rotation_proof",
    "create_witness_attestation", "verify_witness_quorum",
    "find_checkpoint_conflicts",
]
