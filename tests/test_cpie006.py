import unittest

from gilts_continuity.predicate import PredicateRequest, make_predicate_request


class PredicateRequestTests(unittest.TestCase):
    def setUp(self):
        self.nonce = bytes(range(32))
        self.request = make_predicate_request(
            credential_type="GILTS.AgeCredential",
            attribute_name="birth_year_int",
            operator="<=",
            threshold=20080101,
            verifier_id="verifier.example",
            nonce=self.nonce,
            issued_at=100,
            expires_at=200,
            trusted_issuer_ids=("issuer.b", "issuer.a"),
        )

    def test_valid_request_constructs(self):
        self.assertEqual(self.request.operator, "<=")
        self.assertEqual(self.request.nonce_hex, self.nonce.hex())

    def test_validity_window_includes_start_excludes_expiry(self):
        self.assertTrue(self.request.is_valid_at(100))
        self.assertTrue(self.request.is_valid_at(199))
        self.assertFalse(self.request.is_valid_at(200))
        self.assertFalse(self.request.is_valid_at(99))

    def test_canonical_digest_is_stable(self):
        other = make_predicate_request(
            credential_type="GILTS.AgeCredential",
            attribute_name="birth_year_int",
            operator="<=",
            threshold=20080101,
            verifier_id="verifier.example",
            nonce=self.nonce,
            issued_at=100,
            expires_at=200,
            trusted_issuer_ids=("issuer.a", "issuer.b"),
        )
        self.assertEqual(self.request.canonical_json(), other.canonical_json())
        self.assertEqual(self.request.request_digest(), other.request_digest())

    def test_digest_changes_when_threshold_changes(self):
        changed = make_predicate_request(
            credential_type="GILTS.AgeCredential",
            attribute_name="birth_year_int",
            operator="<=",
            threshold=20070101,
            verifier_id="verifier.example",
            nonce=self.nonce,
            issued_at=100,
            expires_at=200,
            trusted_issuer_ids=("issuer.a", "issuer.b"),
        )
        self.assertNotEqual(self.request.request_digest(), changed.request_digest())

    def test_digest_changes_when_verifier_changes(self):
        changed = make_predicate_request(
            credential_type="GILTS.AgeCredential",
            attribute_name="birth_year_int",
            operator="<=",
            threshold=20080101,
            verifier_id="other.example",
            nonce=self.nonce,
            issued_at=100,
            expires_at=200,
            trusted_issuer_ids=("issuer.a", "issuer.b"),
        )
        self.assertNotEqual(self.request.request_digest(), changed.request_digest())

    def test_digest_changes_when_nonce_changes(self):
        changed = make_predicate_request(
            credential_type="GILTS.AgeCredential",
            attribute_name="birth_year_int",
            operator="<=",
            threshold=20080101,
            verifier_id="verifier.example",
            nonce=b"z" * 32,
            issued_at=100,
            expires_at=200,
            trusted_issuer_ids=("issuer.a", "issuer.b"),
        )
        self.assertNotEqual(self.request.request_digest(), changed.request_digest())

    def test_short_nonce_rejected(self):
        with self.assertRaises(ValueError):
            make_predicate_request(
                credential_type="Age", attribute_name="age", operator=">=",
                threshold=18, verifier_id="verifier", nonce=b"short",
                issued_at=1, expires_at=2,
            )

    def test_invalid_operator_rejected(self):
        with self.assertRaises(ValueError):
            PredicateRequest("Age", "age", "==", 18, "verifier", self.nonce.hex(), 1, 2)

    def test_boolean_threshold_rejected(self):
        with self.assertRaises(ValueError):
            PredicateRequest("Age", "age", ">=", True, "verifier", self.nonce.hex(), 1, 2)

    def test_invalid_attribute_name_rejected(self):
        with self.assertRaises(ValueError):
            PredicateRequest("Age", "Birth Date", ">=", 18, "verifier", self.nonce.hex(), 1, 2)

    def test_invalid_time_window_rejected(self):
        with self.assertRaises(ValueError):
            PredicateRequest("Age", "age", ">=", 18, "verifier", self.nonce.hex(), 2, 2)

    def test_duplicate_issuers_rejected(self):
        with self.assertRaises(ValueError):
            PredicateRequest(
                "Age", "age", ">=", 18, "verifier", self.nonce.hex(), 1, 2,
                ("issuer", "issuer"),
            )

    def test_request_digest_is_not_proof(self):
        self.assertEqual(len(self.request.request_digest()), 64)
        self.assertNotIn("proof", self.request.to_dict())

    def test_non_integer_time_rejected(self):
        with self.assertRaises(ValueError):
            self.request.is_valid_at(True)


if __name__ == "__main__":
    unittest.main()
