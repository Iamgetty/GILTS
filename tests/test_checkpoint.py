import unittest

from gilts_continuity import ContinuityChain
from gilts_continuity.checkpoint import (
    CheckpointGuard,
    create_checkpoint,
    verify_checkpoint,
)


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.chain = ContinuityChain.new_demo()
        self.key = self.chain.public_key_bytes

    def test_signed_checkpoint_verifies(self):
        self.chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
        checkpoint = create_checkpoint(self.chain)
        self.assertTrue(verify_checkpoint(checkpoint, self.key))

    def test_checkpoint_rejects_foreign_trust_anchor(self):
        checkpoint = create_checkpoint(self.chain)
        other = ContinuityChain.new_demo()
        self.assertFalse(verify_checkpoint(checkpoint, other.public_key_bytes))

    def test_guard_rejects_stale_checkpoint(self):
        self.chain.append("first")
        first = create_checkpoint(self.chain)
        self.chain.append("second")
        second = create_checkpoint(self.chain)
        guard = CheckpointGuard()
        self.assertTrue(guard.observe(second, extension_verified=True).accepted)
        decision = guard.observe(first, extension_verified=True)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "stale_checkpoint")

    def test_guard_requires_verified_extension(self):
        self.chain.append("first")
        checkpoint = create_checkpoint(self.chain)
        decision = CheckpointGuard().observe(checkpoint)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "extension_not_verified")

    def test_guard_detects_same_size_fork(self):
        self.chain.append("first")
        checkpoint = create_checkpoint(self.chain)
        guard = CheckpointGuard(checkpoint.size, "DIFFERENT-HEAD")
        decision = guard.observe(checkpoint)
        self.assertFalse(decision.accepted)
        self.assertEqual(decision.status, "fork_detected")


if __name__ == "__main__":
    unittest.main()
