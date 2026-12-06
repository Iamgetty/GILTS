"""GILTS synthetic identity continuity research prototype."""
from .engine import ContinuityChain, TransitionRecord, VerificationResult
from .checkpoint import Checkpoint, CheckpointDecision, CheckpointGuard, create_checkpoint, verify_checkpoint

__all__ = [
    "ContinuityChain",
    "TransitionRecord",
    "VerificationResult",
    "Checkpoint",
    "CheckpointDecision",
    "CheckpointGuard",
    "create_checkpoint",
    "verify_checkpoint",
]
