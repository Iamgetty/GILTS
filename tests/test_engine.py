import unittest
from gilts_continuity import ContinuityChain, TransitionRecord


class ContinuityChainTests(unittest.TestCase):
    def setUp(self):
        self.secret = b"x" * 32

    def test_valid_chain(self):
        chain = ContinuityChain.new_demo(self.secret)
        chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
        chain.append("credential_rotated", {"version": 2})
        self.assertTrue(chain.verify().valid)
        self.assertEqual(chain.verify().checked_records, 2)

    def test_tampered_payload_is_detected(self):
        chain = ContinuityChain.new_demo(self.secret)
        first = chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
        chain.records[0] = TransitionRecord(
            first.sequence, first.previous_digest, first.event_type,
            first.public_identifier, {"subject": "SYNTHETIC-IMPOSTOR"},
            first.record_digest, first.signature)
        result = chain.verify()
        self.assertFalse(result.valid)
        self.assertEqual(result.error, "record digest mismatch")

    def test_previous_link_is_checked(self):
        chain = ContinuityChain.new_demo(self.secret)
        chain.append("identity_enrolled")
        second = chain.append("credential_rotated")
        chain.records[1] = TransitionRecord(
            second.sequence, "BROKEN-LINK", second.event_type,
            second.public_identifier, second.payload,
            second.record_digest, second.signature)
        result = chain.verify()
        self.assertFalse(result.valid)
        self.assertEqual(result.error, "previous digest mismatch")

    def test_short_secret_rejected(self):
        with self.assertRaises(ValueError):
            ContinuityChain(b"short")

    def test_empty_event_rejected(self):
        with self.assertRaises(ValueError):
            ContinuityChain.new_demo(self.secret).append(" ")


if __name__ == "__main__":
    unittest.main()
