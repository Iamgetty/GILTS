import unittest
from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.tree_head import (
    create_signed_tree_head,
    verify_signed_tree_head,
)


class SignedTreeHeadTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.trusted = {"publisher-1": self.key.public_key().public_bytes_raw()}
        self.head = create_signed_tree_head(
            identity_ref="GILTS-SYNTHETIC-1",
            tree_size=12,
            root_digest="ab" * 32,
            timestamp=1_800_000_000,
            key_id="publisher-1",
            private_key=self.key,
        )

    def test_valid_signed_tree_head(self):
        self.assertTrue(verify_signed_tree_head(
            self.head, self.trusted, expected_identity_ref="GILTS-SYNTHETIC-1"
        ))

    def test_wrong_identity_scope_rejected(self):
        self.assertFalse(verify_signed_tree_head(
            self.head, self.trusted, expected_identity_ref="OTHER"
        ))

    def test_unknown_publisher_rejected(self):
        self.assertFalse(verify_signed_tree_head(
            self.head, {}, expected_identity_ref="GILTS-SYNTHETIC-1"
        ))

    def test_modified_tree_size_rejected(self):
        self.assertFalse(verify_signed_tree_head(
            replace(self.head, tree_size=13), self.trusted,
            expected_identity_ref="GILTS-SYNTHETIC-1"
        ))

    def test_modified_root_rejected(self):
        self.assertFalse(verify_signed_tree_head(
            replace(self.head, root_digest="cd" * 32), self.trusted,
            expected_identity_ref="GILTS-SYNTHETIC-1"
        ))

    def test_modified_timestamp_rejected(self):
        self.assertFalse(verify_signed_tree_head(
            replace(self.head, timestamp=self.head.timestamp + 1), self.trusted,
            expected_identity_ref="GILTS-SYNTHETIC-1"
        ))

    def test_modified_key_id_rejected(self):
        self.assertFalse(verify_signed_tree_head(
            replace(self.head, key_id="other"), self.trusted,
            expected_identity_ref="GILTS-SYNTHETIC-1"
        ))

    def test_malformed_signature_rejected(self):
        self.assertFalse(verify_signed_tree_head(
            replace(self.head, signature="xyz"), self.trusted,
            expected_identity_ref="GILTS-SYNTHETIC-1"
        ))

    def test_invalid_root_rejected_during_creation(self):
        with self.assertRaises(ValueError):
            create_signed_tree_head(
                identity_ref="id", tree_size=1, root_digest="00",
                timestamp=1, key_id="publisher-1", private_key=self.key,
            )

    def test_zero_tree_size_rejected_during_creation(self):
        with self.assertRaises(ValueError):
            create_signed_tree_head(
                identity_ref="id", tree_size=0, root_digest="ab" * 32,
                timestamp=1, key_id="publisher-1", private_key=self.key,
            )

    def test_boolean_timestamp_rejected(self):
        with self.assertRaises(ValueError):
            create_signed_tree_head(
                identity_ref="id", tree_size=1, root_digest="ab" * 32,
                timestamp=True, key_id="publisher-1", private_key=self.key,
            )


if __name__ == "__main__":
    unittest.main()
