import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.cpie023 import verify_reconciled_witness_bundle
from gilts_continuity.merkle import consistency_proof, tree_hash
from gilts_continuity.tree_head import create_signed_tree_head


class CPIE023Tests(unittest.TestCase):
    def setUp(self):
        self.publisher = Ed25519PrivateKey.generate()
        self.publisher_keys = {"publisher": self.publisher.public_key().public_bytes_raw()}
        self.witness_keys = {f"w{i}": Ed25519PrivateKey.generate() for i in range(3)}
        self.witness_trust = {name: key.public_key().public_bytes_raw() for name, key in self.witness_keys.items()}
        self.identity = "synthetic-identity"
        self.purpose = "synthetic-evidence-review"
        self.commitment = "ab" * 32
        self.challenge = "fresh-verifier-nonce-001"
        self.now = 2_000_000_000
        self.head = create_signed_tree_head(
            identity_ref=self.identity, tree_size=12, root_digest="cd" * 32,
            timestamp=self.now - 10, key_id="publisher", private_key=self.publisher,
        )

    def make(self, witness_id, **overrides):
        args = dict(
            identity_ref=self.identity, purpose_context=self.purpose,
            archive_commitment_sha256=self.commitment, challenge=self.challenge,
            issued_at=self.now - 5, expires_at=self.now + 60,
            witness_id=witness_id, tree_head=self.head,
            private_key=self.witness_keys[witness_id],
        )
        args.update(overrides)
        from gilts_continuity.cpie021 import create_archive_witness_attestation
        return create_archive_witness_attestation(**args)
    def reconciled(self, attestations, proofs=None, **overrides):
        args = dict(
            attestations=attestations, trusted_witnesses=self.witness_trust,
            trusted_publishers=self.publisher_keys,
            expected_identity_ref=self.identity,
            expected_purpose_context=self.purpose,
            expected_archive_commitment_sha256=self.commitment,
            expected_challenge=self.challenge, now=self.now, required_quorum=2,
            consistency_proofs={} if proofs is None else proofs,
        )
        args.update(overrides)
        return verify_reconciled_witness_bundle(**args)

    def test_different_sizes_reconcile_with_valid_consistency_proof(self):
        leaves = [b"event-0", b"event-1", b"event-2", b"event-3", b"event-4"]
        old = create_signed_tree_head(
            identity_ref=self.identity, tree_size=2, root_digest=tree_hash(leaves[:2]),
            timestamp=self.now - 20, key_id="publisher", private_key=self.publisher)
        new = create_signed_tree_head(
            identity_ref=self.identity, tree_size=5, root_digest=tree_hash(leaves),
            timestamp=self.now - 5, key_id="publisher", private_key=self.publisher)
        items = [self.make("w0", tree_head=old), self.make("w1", tree_head=new)]
        proof = consistency_proof(2, leaves)
        proofs = {(2, old.root_digest, 5, new.root_digest): proof}
        decision = self.reconciled(items, proofs)
        self.assertTrue(decision.accepted)
        self.assertEqual(decision.status, "witness_quorum_reconciled")
        self.assertEqual(decision.checkpoint_size, 5)
        self.assertEqual(decision.checkpoint_root, new.root_digest)
        self.assertEqual(decision.observed_checkpoint_sizes, (2, 5))

    def test_missing_consistency_proof_fails_closed(self):
        leaves = [b"event-0", b"event-1", b"event-2"]
        old = create_signed_tree_head(
            identity_ref=self.identity, tree_size=2, root_digest=tree_hash(leaves[:2]),
            timestamp=self.now - 20, key_id="publisher", private_key=self.publisher)
        new = create_signed_tree_head(
            identity_ref=self.identity, tree_size=3, root_digest=tree_hash(leaves),
            timestamp=self.now - 5, key_id="publisher", private_key=self.publisher)
        decision = self.reconciled([self.make("w0", tree_head=old), self.make("w1", tree_head=new)])
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "checkpoint_consistency_proof_missing")

    def test_invalid_consistency_proof_fails_closed(self):
        leaves = [b"event-0", b"event-1", b"event-2"]
        old = create_signed_tree_head(
            identity_ref=self.identity, tree_size=2, root_digest=tree_hash(leaves[:2]),
            timestamp=self.now - 20, key_id="publisher", private_key=self.publisher)
        new = create_signed_tree_head(
            identity_ref=self.identity, tree_size=3, root_digest=tree_hash(leaves),
            timestamp=self.now - 5, key_id="publisher", private_key=self.publisher)
        proofs = {(2, old.root_digest, 3, new.root_digest): ("00" * 32,)}
        decision = self.reconciled([self.make("w0", tree_head=old), self.make("w1", tree_head=new)], proofs)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "checkpoint_consistency_proof_invalid")

    def test_non_extension_cannot_be_selected_as_larger_winner(self):
        old_leaves = [b"event-a", b"event-b"]
        unrelated = [b"event-x", b"event-y", b"event-z"]
        old = create_signed_tree_head(
            identity_ref=self.identity, tree_size=2, root_digest=tree_hash(old_leaves),
            timestamp=self.now - 20, key_id="publisher", private_key=self.publisher)
        new = create_signed_tree_head(
            identity_ref=self.identity, tree_size=3, root_digest=tree_hash(unrelated),
            timestamp=self.now - 5, key_id="publisher", private_key=self.publisher)
        proofs = {(2, old.root_digest, 3, new.root_digest): consistency_proof(2, unrelated)}
        decision = self.reconciled([self.make("w0", tree_head=old), self.make("w1", tree_head=new)], proofs)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "checkpoint_consistency_proof_invalid")

    def test_same_size_fork_rejected_even_when_larger_head_exists(self):
        a = create_signed_tree_head(
            identity_ref=self.identity, tree_size=4, root_digest="11" * 32,
            timestamp=self.now - 20, key_id="publisher", private_key=self.publisher)
        b = create_signed_tree_head(
            identity_ref=self.identity, tree_size=4, root_digest="22" * 32,
            timestamp=self.now - 10, key_id="publisher", private_key=self.publisher)
        larger = create_signed_tree_head(
            identity_ref=self.identity, tree_size=5, root_digest="33" * 32,
            timestamp=self.now - 5, key_id="publisher", private_key=self.publisher)
        decision = self.reconciled([
            self.make("w0", tree_head=a), self.make("w1", tree_head=b),
            self.make("w2", tree_head=larger),
        ], required_quorum=3)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "authenticated_checkpoint_fork")

    def test_same_checkpoint_quorum_needs_no_consistency_proof(self):
        decision = self.reconciled([self.make("w0"), self.make("w1")])
        self.assertTrue(decision.accepted)
        self.assertEqual(decision.status, "witness_quorum_reconciled")
        self.assertEqual(decision.checkpoint_size, self.head.tree_size)

    def test_duplicate_witness_id_rejected(self):
        item = self.make("w0")
        decision = self.reconciled([item, item])
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "duplicate_witness_id")


if __name__ == "__main__":
    unittest.main()
