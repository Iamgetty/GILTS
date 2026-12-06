import unittest
from dataclasses import replace

from gilts_continuity.cpie022 import (
    archive_commitment_leaf, create_archive_inclusion_proof,
    verify_archive_inclusion_proof,
)
from gilts_continuity.merkle import tree_hash


class CPIE022Tests(unittest.TestCase):
    def setUp(self):
        self.commitment = "ab" * 32
        self.leaves = [
            b"synthetic-event-a",
            archive_commitment_leaf(self.commitment),
            b"synthetic-event-b",
            b"synthetic-event-c",
            b"synthetic-event-d",
        ]
        self.proof = create_archive_inclusion_proof(
            commitment_sha256=self.commitment, leaf_index=1, tree_leaves=self.leaves,
        )

    def verify(self, proof=None, **overrides):
        args = dict(
            proof=self.proof if proof is None else proof,
            expected_commitment_sha256=self.commitment,
            expected_tree_size=len(self.leaves),
            expected_tree_root=tree_hash(self.leaves),
        )
        args.update(overrides)
        return verify_archive_inclusion_proof(**args)

    def test_valid_archive_commitment_inclusion(self):
        decision = self.verify()
        self.assertTrue(decision.accepted)
        self.assertEqual(decision.status, "archive_inclusion_verified")

    def test_wrong_commitment_rejected(self):
        decision = self.verify(expected_commitment_sha256="cd" * 32)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "archive_commitment_mismatch")

    def test_wrong_checkpoint_size_rejected(self):
        decision = self.verify(expected_tree_size=6)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "checkpoint_binding_mismatch")

    def test_wrong_checkpoint_root_rejected(self):
        decision = self.verify(expected_tree_root="cd" * 32)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "checkpoint_binding_mismatch")

    def test_tampered_path_rejected(self):
        path = list(self.proof.proof_path)
        path[0] = ("00" if path[0][:2] != "00" else "01") + path[0][2:]
        decision = self.verify(replace(self.proof, proof_path=tuple(path)))
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "invalid_inclusion_proof")

    def test_wrong_leaf_cannot_be_proved_at_creation(self):
        leaves = list(self.leaves)
        leaves[1] = b"not-the-archive-commitment"
        with self.assertRaises(ValueError):
            create_archive_inclusion_proof(
                commitment_sha256=self.commitment, leaf_index=1, tree_leaves=leaves,
            )

    def test_invalid_commitment_encoding_rejected(self):
        with self.assertRaises(ValueError):
            archive_commitment_leaf("not-a-digest")
        with self.assertRaises(ValueError):
            archive_commitment_leaf("ab" * 31)

    def test_invalid_proof_representation_rejected(self):
        decision = verify_archive_inclusion_proof(
            object(), expected_commitment_sha256=self.commitment,
            expected_tree_size=5, expected_tree_root=tree_hash(self.leaves),
        )
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "malformed_inclusion_proof")

    def test_boolean_indices_and_sizes_rejected(self):
        bad_index = verify_archive_inclusion_proof(
            replace(self.proof, leaf_index=True),
            expected_commitment_sha256=self.commitment,
            expected_tree_size=5, expected_tree_root=tree_hash(self.leaves),
        )
        bad_size = self.verify(expected_tree_size=True)
        self.assertFalse(bad_index.accepted)
        self.assertFalse(bad_size.accepted)
        self.assertEqual(bad_index.status, "malformed_inclusion_proof")
        self.assertEqual(bad_size.status, "malformed_inclusion_proof")


if __name__ == "__main__":
    unittest.main()
