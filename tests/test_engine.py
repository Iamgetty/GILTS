import unittest
from dataclasses import replace

from gilts_continuity import ContinuityChain


class ContinuityChainTests(unittest.TestCase):
    def setUp(self):
        self.chain = ContinuityChain.new_demo()
        self.trusted_key = self.chain.public_key_bytes

    def test_valid_chain_with_enrolled_key(self):
        self.chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
        self.chain.append("credential_rotated", {"version": 2})
        result = self.chain.verify(self.trusted_key)
        self.assertTrue(result.valid)
        self.assertEqual(result.checked_records, 2)

    def test_tampered_payload_is_detected(self):
        first = self.chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
        self.chain.records[0] = replace(
            first, payload={"subject": "SYNTHETIC-IMPOSTOR"}
        )
        result = self.chain.verify(self.trusted_key)
        self.assertFalse(result.valid)
        self.assertEqual(result.error, "record digest mismatch")

    def test_previous_link_is_checked(self):
        self.chain.append("identity_enrolled")
        second = self.chain.append("credential_rotated")
        self.chain.records[1] = replace(second, previous_digest="BROKEN-LINK")
        result = self.chain.verify(self.trusted_key)
        self.assertFalse(result.valid)
        self.assertEqual(result.error, "previous digest mismatch")

    def test_untrusted_key_is_rejected(self):
        self.chain.append("identity_enrolled")
        foreign = ContinuityChain.new_demo()
        result = self.chain.verify(foreign.public_key_bytes)
        self.assertFalse(result.valid)
        self.assertEqual(result.error, "trusted public key mismatch")

    def test_empty_event_rejected(self):
        with self.assertRaises(ValueError):
            self.chain.append(" ")

    def test_non_object_payload_rejected(self):
        with self.assertRaises(ValueError):
            self.chain.append("event", ["not", "an", "object"])

    def test_non_json_payload_rejected(self):
        with self.assertRaises(TypeError):
            self.chain.append("event", {"not_json": object()})

    def test_non_finite_number_rejected(self):
        with self.assertRaises(ValueError):
            self.chain.append("event", {"not_finite": float("nan")})

    def test_long_chain_of_ten_thousand_transitions(self):
        for index in range(10_000):
            self.chain.append("synthetic_transition", {"counter": index})
        result = self.chain.verify(self.trusted_key)
        self.assertTrue(result.valid)
        self.assertEqual(result.checked_records, 10_000)

    def test_export_is_json_serializable(self):
        self.chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
        import json
        json.dumps(self.chain.export_records())


if __name__ == "__main__":
    unittest.main()
