import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.anchoring import verify_witnessed_checkpoint
from gilts_continuity.distributed import create_witness_attestation

class WitnessedCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.keys = {name: Ed25519PrivateKey.generate() for name in ("w1", "w2", "w3")}
        self.trusted = {name: key.public_key().public_bytes_raw() for name, key in self.keys.items()}

    def attest(self, size=10, head="head-a", identity="GILTS-SYNTHETIC-1", witnesses=("w1", "w2")):
        return [create_witness_attestation(identity, size, head, name, self.keys[name]) for name in witnesses]

    def verify(self, attestations, **overrides):
        args = dict(identity_ref="GILTS-SYNTHETIC-1", checkpoint_size=10, head_digest="head-a",
            attestations=attestations, trusted_witnesses=self.trusted, required_quorum=2,
            previous_size=9, previous_head_digest="head-before", extension_verified=True)
        args.update(overrides)
        return verify_witnessed_checkpoint(**args)

    def test_independent_witness_quorum_accepts_checkpoint(self):
        result = self.verify(self.attest())
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "advanced")
        self.assertEqual(result.valid_witnesses, ("w1", "w2"))

    def test_insufficient_quorum_rejected(self):
        result = self.verify(self.attest(witnesses=("w1",)))
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_witness_quorum")

    def test_untrusted_witness_does_not_count(self):
        forged = create_witness_attestation("GILTS-SYNTHETIC-1", 10, "head-a", "unknown", Ed25519PrivateKey.generate())
        result = self.verify(self.attest(witnesses=("w1",)) + [forged])
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_witness_quorum")

    def test_same_size_different_witnessed_heads_detect_split_view(self):
        result = self.verify(self.attest() + self.attest(head="head-b", witnesses=("w3",)))
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "split_view_detected")

    def test_untrusted_conflicting_head_does_not_trigger_split_view(self):
        forged = create_witness_attestation("GILTS-SYNTHETIC-1", 10, "head-b", "unknown", Ed25519PrivateKey.generate())
        result = self.verify(self.attest() + [forged])
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "advanced")

    def test_invalid_signature_using_trusted_witness_id_does_not_trigger_split_view(self):
        forged = create_witness_attestation("GILTS-SYNTHETIC-1", 10, "head-b", "w3", Ed25519PrivateKey.generate())
        result = self.verify(self.attest() + [forged])
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "advanced")

    def test_stale_checkpoint_rejected_even_with_quorum(self):
        result = self.verify(self.attest(size=8), checkpoint_size=8, previous_size=9)
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "stale_checkpoint")

    def test_same_size_different_head_rejected_as_fork(self):
        result = self.verify(self.attest(size=9, head="other-head"), checkpoint_size=9,
            head_digest="other-head", previous_size=9, previous_head_digest="trusted-head")
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "fork_detected")

    def test_advance_requires_chain_extension_verification(self):
        result = self.verify(self.attest(), extension_verified=False)
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "extension_not_verified")

    def test_same_checkpoint_is_accepted_as_unchanged(self):
        result = self.verify(self.attest(size=9, head="trusted-head"), checkpoint_size=9,
            head_digest="trusted-head", previous_size=9, previous_head_digest="trusted-head")
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "unchanged")

    def test_wrong_identity_witnesses_do_not_count(self):
        result = self.verify(self.attest(identity="OTHER-IDENTITY"))
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_witness_quorum")

if __name__ == "__main__":
    unittest.main()
