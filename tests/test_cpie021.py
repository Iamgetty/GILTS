import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.cpie021 import (
    create_archive_witness_attestation, verify_archive_witness_bundle,
)
from gilts_continuity.tree_head import create_signed_tree_head


class CPIE021Tests(unittest.TestCase):
    def setUp(self):
        self.publisher = Ed25519PrivateKey.generate()
        self.publisher_keys = {"publisher": self.publisher.public_key().public_bytes_raw()}
        self.witness_keys = {
            f"w{i}": Ed25519PrivateKey.generate() for i in range(3)
        }
        self.witness_trust = {
            name: key.public_key().public_bytes_raw()
            for name, key in self.witness_keys.items()
        }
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
        return create_archive_witness_attestation(**args)

    def verify(self, items, **overrides):
        args = dict(
            attestations=items, trusted_witnesses=self.witness_trust,
            trusted_publishers=self.publisher_keys,
            expected_identity_ref=self.identity,
            expected_purpose_context=self.purpose,
            expected_archive_commitment_sha256=self.commitment,
            expected_challenge=self.challenge, now=self.now, required_quorum=2,
        )
        args.update(overrides)
        return verify_archive_witness_bundle(**args)

    def test_two_of_three_matching_witnesses_pass(self):
        decision = self.verify([self.make("w0"), self.make("w1")])
        self.assertTrue(decision.accepted)
        self.assertEqual(decision.status, "witness_quorum_verified")
        self.assertEqual(decision.valid_witnesses, ("w0", "w1"))

    def test_duplicate_witness_does_not_increase_quorum(self):
        item = self.make("w0")
        decision = self.verify([item, item])
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "duplicate_witness_id")

    def test_wrong_archive_commitment_rejected(self):
        item = self.make("w0", archive_commitment_sha256="ef" * 32)
        decision = self.verify([item, self.make("w1")])
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "insufficient_fresh_witness_quorum")

    def test_wrong_purpose_scope_rejected(self):
        item = self.make("w0", purpose_context="different-purpose")
        decision = self.verify([item, self.make("w1")])
        self.assertFalse(decision.accepted)

    def test_stale_challenge_rejected(self):
        item = self.make("w0", challenge="old-challenge")
        decision = self.verify([item, self.make("w1")])
        self.assertFalse(decision.accepted)

    def test_expired_attestation_rejected(self):
        item = self.make("w0", expires_at=self.now)
        decision = self.verify([item, self.make("w1")])
        self.assertFalse(decision.accepted)

    def test_future_issued_attestation_rejected(self):
        item = self.make("w0", issued_at=self.now + 1, expires_at=self.now + 60)
        decision = self.verify([item, self.make("w1")])
        self.assertFalse(decision.accepted)

    def test_same_size_conflicting_roots_report_fork(self):
        other_head = create_signed_tree_head(
            identity_ref=self.identity, tree_size=12, root_digest="ef" * 32,
            timestamp=self.now - 10, key_id="publisher", private_key=self.publisher,
        )
        decision = self.verify([
            self.make("w0"), self.make("w1", tree_head=other_head),
        ])
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "authenticated_checkpoint_fork")

    def test_different_sizes_are_not_automatically_ordered(self):
        newer = create_signed_tree_head(
            identity_ref=self.identity, tree_size=13, root_digest="ef" * 32,
            timestamp=self.now - 5, key_id="publisher", private_key=self.publisher,
        )
        decision = self.verify([
            self.make("w0"), self.make("w1", tree_head=newer),
        ])
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "checkpoint_disagreement_requires_consistency")

    def test_invalid_witness_signature_rejected(self):
        from dataclasses import replace
        item = self.make("w0")
        tampered = replace(item, signature_hex="00" * 64)
        decision = self.verify([tampered, self.make("w1")])
        self.assertFalse(decision.accepted)

    def test_wrong_publisher_key_rejected(self):
        decision = self.verify(
            [self.make("w0"), self.make("w1")],
            trusted_publishers={"other": self.publisher_keys["publisher"]},
        )
        self.assertFalse(decision.accepted)

    def test_future_publisher_checkpoint_is_rejected(self):
        future_head = create_signed_tree_head(
            identity_ref=self.identity, tree_size=12, root_digest="cd" * 32,
            timestamp=self.now + 1, key_id="publisher", private_key=self.publisher,
        )
        decision = self.verify([
            self.make("w0", tree_head=future_head), self.make("w1"),
        ])
        self.assertFalse(decision.accepted)

    def test_same_size_fork_is_detected_even_with_another_tree_size(self):
        conflicting = create_signed_tree_head(
            identity_ref=self.identity, tree_size=12, root_digest="ef" * 32,
            timestamp=self.now - 8, key_id="publisher", private_key=self.publisher,
        )
        newer = create_signed_tree_head(
            identity_ref=self.identity, tree_size=13, root_digest="aa" * 32,
            timestamp=self.now - 4, key_id="publisher", private_key=self.publisher,
        )
        decision = self.verify([
            self.make("w0", tree_head=conflicting),
            self.make("w1", tree_head=newer),
            self.make("w2"),
        ], required_quorum=3)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "authenticated_checkpoint_fork")


if __name__ == "__main__":
    unittest.main()
