import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.anchoring import verify_witnessed_checkpoint_with_consistency
from gilts_continuity.distributed import create_witness_attestation
from gilts_continuity.merkle import consistency_proof, tree_hash


class CPIE010CheckpointConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.keys = {name: Ed25519PrivateKey.generate() for name in ("w1", "w2", "w3")}
        self.trusted = {name: key.public_key().public_bytes_raw() for name, key in self.keys.items()}
        self.leaves = [f"synthetic-event-{i}".encode() for i in range(1, 18)]
        self.old_size = 8
        self.new_size = 17
        self.old_root = tree_hash(self.leaves[:self.old_size])
        self.new_root = tree_hash(self.leaves)
        self.proof = consistency_proof(self.old_size, self.leaves)

    def attest(self, size, head, witnesses=("w1", "w2")):
        return [
            create_witness_attestation("GILTS-SYNTHETIC-1", size, head, name, self.keys[name])
            for name in witnesses
        ]

    def verify(self, *, proof=None, head=None, size=None, previous_size=None, previous_head=None):
        new_size = self.new_size if size is None else size
        new_head = self.new_root if head is None else head
        old_size = self.old_size if previous_size is None else previous_size
        old_head = self.old_root if previous_head is None else previous_head
        return verify_witnessed_checkpoint_with_consistency(
            identity_ref="GILTS-SYNTHETIC-1",
            checkpoint_size=new_size,
            head_digest=new_head,
            attestations=self.attest(new_size, new_head),
            trusted_witnesses=self.trusted,
            required_quorum=2,
            previous_size=old_size,
            previous_head_digest=old_head,
            consistency_proof=self.proof if proof is None else proof,
        )

    def test_valid_merkle_extension_and_witness_quorum_accepted(self):
        result = self.verify()
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "advanced")
        self.assertEqual(result.valid_witnesses, ("w1", "w2"))

    def test_missing_proof_rejected(self):
        result = self.verify(proof=())
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "consistency_proof_invalid")

    def test_tampered_proof_rejected(self):
        bad = list(self.proof)
        bad[0] = "00" * 32
        result = self.verify(proof=bad)
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "consistency_proof_invalid")

    def test_wrong_old_root_rejected(self):
        result = self.verify(previous_head="11" * 32)
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "consistency_proof_invalid")

    def test_wrong_new_root_rejected(self):
        result = self.verify(head="22" * 32)
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "consistency_proof_invalid")

    def test_witness_quorum_still_required_after_valid_proof(self):
        result = verify_witnessed_checkpoint_with_consistency(
            identity_ref="GILTS-SYNTHETIC-1",
            checkpoint_size=self.new_size,
            head_digest=self.new_root,
            attestations=self.attest(self.new_size, self.new_root, ("w1",)),
            trusted_witnesses=self.trusted,
            required_quorum=2,
            previous_size=self.old_size,
            previous_head_digest=self.old_root,
            consistency_proof=self.proof,
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_witness_quorum")

    def test_same_checkpoint_remains_unchanged_without_proof(self):
        result = self.verify(
            size=self.old_size,
            head=self.old_root,
            previous_size=self.old_size,
            previous_head=self.old_root,
            proof=(),
        )
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "unchanged")

    def test_stale_checkpoint_rejected(self):
        result = self.verify(
            size=7,
            head=self.old_root,
            previous_size=8,
            previous_head=self.old_root,
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "stale_checkpoint")


if __name__ == "__main__":
    unittest.main()
