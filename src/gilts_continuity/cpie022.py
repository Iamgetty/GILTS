"""CPIE-022: Merkle inclusion proofs for CPIE-020 archive commitments.

The leaf encoding is protocol-specific and domain-separated. Proof generation
and verification reuse the RFC 9162 Merkle primitives in merkle.py.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Sequence

from .merkle import inclusion_proof, tree_hash, verify_inclusion


_LEAF_DOMAIN = b"GILTS-CPIE-022-ARCHIVE-COMMITMENT-LEAF-v1\x00"


def archive_commitment_leaf(commitment_sha256: str) -> bytes:
    if not isinstance(commitment_sha256, str):
        raise TypeError("commitment_sha256 must be hexadecimal text")
    try:
        digest = bytes.fromhex(commitment_sha256)
    except ValueError as exc:
        raise ValueError("commitment_sha256 must be a SHA-256 digest") from exc
    if len(digest) != 32:
        raise ValueError("commitment_sha256 must be a 32-byte SHA-256 digest")
    return _LEAF_DOMAIN + digest


@dataclass(frozen=True)
class ArchiveInclusionProof:
    commitment_sha256: str
    leaf_index: int
    tree_size: int
    root_digest: str
    proof_path: tuple[str, ...]


@dataclass(frozen=True)
class ArchiveInclusionDecision:
    accepted: bool
    status: str
    leaf_index: int | None
    tree_size: int | None
    root_digest: str | None
    explanation: str


def create_archive_inclusion_proof(
    *, commitment_sha256: str, leaf_index: int, tree_leaves: Sequence[bytes],
) -> ArchiveInclusionProof:
    """Create a proof only when the selected tree leaf is the exact archive leaf."""
    leaf = archive_commitment_leaf(commitment_sha256)
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
        raise TypeError("leaf_index must be an integer")
    if not tree_leaves or leaf_index < 0 or leaf_index >= len(tree_leaves):
        raise ValueError("leaf_index must identify a tree leaf")
    if tree_leaves[leaf_index] != leaf:
        raise ValueError("selected tree leaf is not the expected archive commitment leaf")
    return ArchiveInclusionProof(
        commitment_sha256.lower(), leaf_index, len(tree_leaves),
        tree_hash(tree_leaves), inclusion_proof(leaf_index, tree_leaves),
    )


def verify_archive_inclusion_proof(
    proof: ArchiveInclusionProof,
    *,
    expected_commitment_sha256: str,
    expected_tree_size: int,
    expected_tree_root: str,
) -> ArchiveInclusionDecision:
    """Verify archive leaf membership and bind it to an authenticated witness head."""
    if not isinstance(proof, ArchiveInclusionProof):
        return ArchiveInclusionDecision(False, "malformed_inclusion_proof", None, None, None,
            "The inclusion proof has an unsupported representation.")
    if (
        not isinstance(proof.commitment_sha256, str)
        or not isinstance(proof.root_digest, str)
        or isinstance(proof.leaf_index, bool) or not isinstance(proof.leaf_index, int)
        or isinstance(proof.tree_size, bool) or not isinstance(proof.tree_size, int)
        or not isinstance(expected_commitment_sha256, str)
        or not isinstance(expected_tree_root, str)
        or isinstance(expected_tree_size, bool) or not isinstance(expected_tree_size, int)
    ):
        return ArchiveInclusionDecision(False, "malformed_inclusion_proof",
            None, None, None, "The inclusion proof or expected checkpoint fields have invalid types.")
    if proof.commitment_sha256.lower() != expected_commitment_sha256.lower():
        return ArchiveInclusionDecision(False, "archive_commitment_mismatch",
            proof.leaf_index, proof.tree_size, proof.root_digest,
            "The proof is for a different CPIE-020 archive commitment.")
    if proof.tree_size != expected_tree_size or proof.root_digest.lower() != expected_tree_root.lower():
        return ArchiveInclusionDecision(False, "checkpoint_binding_mismatch",
            proof.leaf_index, proof.tree_size, proof.root_digest,
            "The inclusion proof does not match the witness-authenticated checkpoint.")
    try:
        leaf = archive_commitment_leaf(expected_commitment_sha256)
    except (TypeError, ValueError):
        return ArchiveInclusionDecision(False, "invalid_expected_commitment",
            proof.leaf_index, proof.tree_size, proof.root_digest,
            "The expected archive commitment is not a SHA-256 digest.")
    accepted = verify_inclusion(
        leaf, proof.leaf_index, proof.tree_size, proof.proof_path,
        expected_tree_root,
    )
    return ArchiveInclusionDecision(
        accepted, "archive_inclusion_verified" if accepted else "invalid_inclusion_proof",
        proof.leaf_index, proof.tree_size, proof.root_digest,
        "The exact domain-separated archive commitment leaf is included in the publisher checkpoint."
        if accepted else "The Merkle inclusion path does not reconstruct the expected checkpoint root.",
    )
