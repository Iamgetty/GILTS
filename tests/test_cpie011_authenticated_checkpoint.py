import unittest
from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.anchoring import verify_authenticated_witnessed_checkpoint
from gilts_continuity.distributed import create_witness_attestation
from gilts_continuity.merkle import consistency_proof, tree_hash
from gilts_continuity.tree_head import create_signed_tree_head


class AuthenticatedCheckpointCompositionTests(unittest.TestCase):
    def setUp(self):
        self.publisher = Ed25519PrivateKey.generate()
        self.publishers = {"publisher-1": self.publisher.public_key().public_bytes_raw()}
        self.witness_keys = {name: Ed25519PrivateKey.generate() for name in ("w1", "w2", "w3")}
        self.witnesses = {
            name: key.public_key().public_bytes_raw()
            for name, key in self.witness_keys.items()
        }
        self.leaves = [f"event-{i}".encode() for i in range(1, 14)]
        self.old_size = 8
        self.new_size = 13
        self.old_root = tree_hash(self.leaves[:self.old_size])
        self.new_root = tree_hash(self.leaves)
        self.proof = consistency_proof(self.old_size, self.leaves)
        self.head = create_signed_tree_head(
            identity_ref="GILTS-SYNTHETIC-2",
            tree_size=self.new_size,
            root_digest=self.new_root,
            timestamp=1_800_000_000,
            key_id="publisher-1",
            private_key=self.publisher,
        )

    def attest(self, head=None, names=("w1", "w2")):
        h = self.head if head is None else head
        return [
            create_witness_attestation(
                h.identity_ref, h.tree_size, h.root_digest, name,
                self.witness_keys[name],
            )
            for name in names
        ]

    def verify(self, *, head=None, proof=None, names=("w1", "w2"), expected="GILTS-SYNTHETIC-2"):
        h = self.head if head is None else head
        return verify_authenticated_witnessed_checkpoint(
            signed_tree_head=h,
            trusted_publishers=self.publishers,
            expected_identity_ref=expected,
            attestations=self.attest(h, names),
            trusted_witnesses=self.witnesses,
            required_quorum=2,
            previous_size=self.old_size,
            previous_head_digest=self.old_root,
            consistency_proof=self.proof if proof is None else proof,
        )

    def test_signed_tree_head_merkle_proof_and_witnesses_all_required(self):
        result = self.verify()
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "advanced")

    def test_modified_signed_root_rejected_before_witness_validation(self):
        result = self.verify(head=replace(self.head, root_digest="cd" * 32))
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "publisher_signature_invalid")

    def test_wrong_identity_scope_rejected(self):
        result = self.verify(expected="OTHER-IDENTITY")
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "publisher_signature_invalid")

    def test_valid_signature_with_invalid_merkle_proof_rejected(self):
        result = self.verify(proof=())
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "consistency_proof_invalid")

    def test_valid_signature_and_proof_without_witness_quorum_rejected(self):
        result = self.verify(names=("w1",))
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_witness_quorum")

    def test_untrusted_publisher_rejected(self):
        result = verify_authenticated_witnessed_checkpoint(
            signed_tree_head=self.head,
            trusted_publishers={},
            expected_identity_ref="GILTS-SYNTHETIC-2",
            attestations=self.attest(),
            trusted_witnesses=self.witnesses,
            required_quorum=2,
            previous_size=self.old_size,
            previous_head_digest=self.old_root,
            consistency_proof=self.proof,
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "publisher_signature_invalid")


if __name__ == "__main__":
    unittest.main()
