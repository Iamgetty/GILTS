"""GILTS synthetic identity continuity research prototype."""
from .engine import ContinuityChain, TransitionRecord, VerificationResult
from .anchoring import AnchorDecision, verify_witnessed_checkpoint, verify_witnessed_checkpoint_with_consistency, verify_authenticated_witnessed_checkpoint
from .merkle import leaf_hash, tree_hash, consistency_proof, verify_consistency, inclusion_proof, verify_inclusion
from .tree_head import SignedTreeHead, create_signed_tree_head, verify_signed_tree_head
from .rollback import WitnessFloorStore, WitnessFloorReceipt, FloorQuorumDecision, verify_floor_quorum
from .gossip import GossipObservation, ReconciliationDecision, create_gossip_observation, verify_gossip_observation, reconcile_observations
from .partition import CausalEvent, PartitionReconciliation, create_causal_event, verify_causal_event, reconcile_partition_histories
from .claim_conflicts import ClaimAssertion, ClaimConflict, ClaimReconciliation, create_claim_assertion, verify_claim_assertion, reconcile_claims
from .evidence import EvidenceAttestation, TrustedEvidenceIssuer, EvidenceCheck, EvidenceAssessment, create_evidence_attestation, verify_evidence_attestation, assess_independent_evidence
from .cpie017 import KeyStatusEvent, KeyHistoryResult, create_key_status_event, verify_key_status_history
from .cpie018 import ArchiveManifest, ArchiveArtifact, EvidenceArchive, ArchiveVerification, create_evidence_archive, verify_evidence_archive, compute_core_archive_commitment
from .cpie019 import TimestampValidation, validate_rfc3161_timestamp
from .cpie020 import ComponentResult, CompositePolicy, CompositeValidationReport, encode_evidence_attestation, decode_evidence_attestation, encode_key_status_history, decode_key_status_history, validate_composite_evidence
from .cpie021 import ArchiveWitnessAttestation, WitnessBundleDecision, create_archive_witness_attestation, verify_archive_witness_attestation, verify_archive_witness_bundle
from .cpie023 import ReconciledWitnessDecision, verify_reconciled_witness_bundle
from .cpie022 import ArchiveInclusionProof, ArchiveInclusionDecision, archive_commitment_leaf, create_archive_inclusion_proof, verify_archive_inclusion_proof
from .checkpoint import Checkpoint, CheckpointDecision, CheckpointGuard, create_checkpoint, verify_checkpoint
from .distributed import (
    KeyRotationProof, WitnessAttestation, QuorumResult,
    create_rotation_proof, verify_rotation_proof,
    create_witness_attestation, verify_witness_quorum,
    find_checkpoint_conflicts,
)
from .recovery import (
    RecoveryApproval, RecoveryCertificate, public_key_fingerprint,
    create_recovery_approval, create_recovery_certificate,
    verify_recovery_certificate,
)
from .reconstruction import (
    EvidenceFragment, ReconstructedClaim, ReconstructionReport,
    digest_claim, create_evidence_fragment, reconstruct_evidence,
)
from .predicate import PredicateRequest, make_predicate_request
from .nonce_registry import NonceRegistry, NonceReplayError
from .sqlite_nonce_registry import SQLiteNonceRegistry
from .privacy import (
    SelectiveCredential, ClaimDisclosure, SelectivePresentation, PresentationResult,
    derive_contextual_reference, issue_selective_credential,
    create_selective_presentation, verify_selective_presentation,
)

__all__ = [
    "ContinuityChain", "TransitionRecord", "VerificationResult",
    "AnchorDecision", "verify_witnessed_checkpoint", "verify_witnessed_checkpoint_with_consistency", "verify_authenticated_witnessed_checkpoint",
    "leaf_hash", "tree_hash", "consistency_proof", "verify_consistency", "inclusion_proof", "verify_inclusion",
    "SignedTreeHead", "create_signed_tree_head", "verify_signed_tree_head",
    "WitnessFloorStore", "WitnessFloorReceipt", "FloorQuorumDecision", "verify_floor_quorum",
    "GossipObservation", "ReconciliationDecision", "create_gossip_observation",
    "verify_gossip_observation", "reconcile_observations",
    "CausalEvent", "PartitionReconciliation", "create_causal_event",
    "verify_causal_event", "reconcile_partition_histories",
    "ClaimAssertion", "ClaimConflict", "ClaimReconciliation",
    "create_claim_assertion", "verify_claim_assertion", "reconcile_claims",
    "EvidenceAttestation", "TrustedEvidenceIssuer", "EvidenceCheck", "EvidenceAssessment",
    "create_evidence_attestation", "verify_evidence_attestation", "assess_independent_evidence",
    "KeyStatusEvent", "KeyHistoryResult", "create_key_status_event", "verify_key_status_history",
    "ArchiveManifest", "ArchiveArtifact", "EvidenceArchive", "ArchiveVerification", "create_evidence_archive", "verify_evidence_archive", "compute_core_archive_commitment",
    "TimestampValidation", "validate_rfc3161_timestamp",
    "ComponentResult", "CompositePolicy", "CompositeValidationReport",
    "encode_evidence_attestation", "decode_evidence_attestation",
    "encode_key_status_history", "decode_key_status_history", "validate_composite_evidence",
    "ArchiveWitnessAttestation", "WitnessBundleDecision",
    "create_archive_witness_attestation", "verify_archive_witness_attestation", "verify_archive_witness_bundle",
    "ReconciledWitnessDecision", "verify_reconciled_witness_bundle",
    "ArchiveInclusionProof", "ArchiveInclusionDecision", "archive_commitment_leaf",
    "create_archive_inclusion_proof", "verify_archive_inclusion_proof",
    "Checkpoint", "CheckpointDecision", "CheckpointGuard",
    "create_checkpoint", "verify_checkpoint",
    "KeyRotationProof", "WitnessAttestation", "QuorumResult",
    "create_rotation_proof", "verify_rotation_proof",
    "create_witness_attestation", "verify_witness_quorum",
    "find_checkpoint_conflicts",
    "RecoveryApproval", "RecoveryCertificate", "public_key_fingerprint",
    "create_recovery_approval", "create_recovery_certificate",
    "verify_recovery_certificate",
    "EvidenceFragment", "ReconstructedClaim", "ReconstructionReport",
    "digest_claim", "create_evidence_fragment", "reconstruct_evidence",
    "SelectiveCredential", "ClaimDisclosure", "SelectivePresentation", "PresentationResult",
    "PredicateRequest", "make_predicate_request",
    "NonceRegistry", "NonceReplayError", "SQLiteNonceRegistry",
    "derive_contextual_reference", "issue_selective_credential",
    "create_selective_presentation", "verify_selective_presentation",
]
