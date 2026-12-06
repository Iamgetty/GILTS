import unittest
from gilts_continuity.merkle import (consistency_proof, tree_hash, verify_consistency, inclusion_proof, verify_inclusion)

class MerkleConsistencyTests(unittest.TestCase):
    def test_all_size_pairs_through_64(self):
        leaves = [f"synthetic-event-{i}".encode() for i in range(64)]
        for new_size in range(2, len(leaves) + 1):
            for old_size in range(1, new_size):
                with self.subTest(old_size=old_size, new_size=new_size):
                    proof = consistency_proof(old_size, leaves[:new_size])
                    self.assertTrue(verify_consistency(
                        old_size, new_size,
                        tree_hash(leaves[:old_size]), tree_hash(leaves[:new_size]), proof
                    ))

    def test_tampered_proof_rejected(self):
        leaves = [f"event-{i}".encode() for i in range(13)]
        proof = list(consistency_proof(5, leaves))
        proof[0] = ("00" if proof[0][:2] != "00" else "01") + proof[0][2:]
        self.assertFalse(verify_consistency(5, 13, tree_hash(leaves[:5]), tree_hash(leaves), proof))

    def test_wrong_old_root_rejected(self):
        leaves = [f"event-{i}".encode() for i in range(9)]
        proof = consistency_proof(4, leaves)
        self.assertFalse(verify_consistency(4, 9, "00" * 32, tree_hash(leaves), proof))

    def test_wrong_new_root_rejected(self):
        leaves = [f"event-{i}".encode() for i in range(9)]
        proof = consistency_proof(4, leaves)
        self.assertFalse(verify_consistency(4, 9, tree_hash(leaves[:4]), "ff" * 32, proof))

    def test_wrong_tree_sizes_rejected(self):
        self.assertFalse(verify_consistency(0, 3, "00" * 32, "11" * 32, []))
        self.assertFalse(verify_consistency(3, 3, "00" * 32, "11" * 32, []))
        self.assertFalse(verify_consistency(4, 3, "00" * 32, "11" * 32, []))

    def test_malformed_hex_and_hash_lengths_rejected(self):
        self.assertFalse(verify_consistency(1, 2, "not-hex", "00" * 32, []))
        self.assertFalse(verify_consistency(1, 2, "00", "11" * 32, ["22" * 32]))

    def test_proof_size_is_logarithmic_bound(self):
        leaves = [f"event-{i}".encode() for i in range(1024)]
        proof = consistency_proof(511, leaves)
        self.assertLessEqual(len(proof), 11)
        self.assertTrue(verify_consistency(511, 1024, tree_hash(leaves[:511]), tree_hash(leaves), proof))

    def test_generation_requires_valid_old_size(self):
        with self.assertRaises(ValueError):
            consistency_proof(0, [b"a", b"b"])
        with self.assertRaises(ValueError):
            consistency_proof(2, [b"a", b"b"])

    def test_leaf_data_must_be_bytes(self):
        with self.assertRaises(TypeError):
            tree_hash(["not-bytes"])

    def test_all_leaf_positions_through_64(self):
        leaves = [f"synthetic-event-{i}".encode() for i in range(64)]
        for size in range(1, len(leaves) + 1):
            for index in range(size):
                with self.subTest(size=size, index=index):
                    proof = inclusion_proof(index, leaves[:size])
                    self.assertTrue(verify_inclusion(
                        leaves[index], index, size, proof, tree_hash(leaves[:size])
                    ))

    def test_inclusion_tampering_and_wrong_leaf_rejected(self):
        leaves = [f"event-{i}".encode() for i in range(17)]
        proof = list(inclusion_proof(8, leaves))
        proof[0] = ("00" if proof[0][:2] != "00" else "01") + proof[0][2:]
        self.assertFalse(verify_inclusion(leaves[8], 8, 17, proof, tree_hash(leaves)))
        valid = inclusion_proof(8, leaves)
        self.assertFalse(verify_inclusion(b"wrong leaf", 8, 17, valid, tree_hash(leaves)))

    def test_inclusion_rejects_bad_index_size_and_hashes(self):
        leaves = [b"a", b"b", b"c"]
        proof = inclusion_proof(0, leaves)
        root = tree_hash(leaves)
        self.assertFalse(verify_inclusion(b"a", -1, 3, proof, root))
        self.assertFalse(verify_inclusion(b"a", 3, 3, proof, root))
        self.assertFalse(verify_inclusion(b"a", 0, 0, proof, root))
        self.assertFalse(verify_inclusion(b"a", 0, 3, ["not-hex"], root))
        with self.assertRaises(ValueError):
            inclusion_proof(3, leaves)

    def test_inclusion_proof_size_is_logarithmic_bound(self):
        leaves = [f"event-{i}".encode() for i in range(1024)]
        proof = inclusion_proof(777, leaves)
        self.assertLessEqual(len(proof), 10)
        self.assertTrue(verify_inclusion(leaves[777], 777, 1024, proof, tree_hash(leaves)))

if __name__ == "__main__":
    unittest.main()
