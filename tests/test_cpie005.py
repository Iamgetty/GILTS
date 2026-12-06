import unittest
from dataclasses import replace
import base64
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.privacy import derive_contextual_reference, issue_selective_credential, create_selective_presentation, verify_selective_presentation


def raw_public(key):
    return key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


class Cpie005PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.issuer = Ed25519PrivateKey.generate()
        self.holder = Ed25519PrivateKey.generate()
        self.now = 1_800_000_100
        self.attributes = {"age_over_18": True, "country": "NG", "full_name": "Synthetic Test Person", "membership": "active"}
        self.credential, self.salts = issue_selective_credential(self.attributes, holder_public_key=self.holder.public_key(), issuer_private_key=self.issuer, issued_at=self.now - 10, expires_at=self.now + 100)

    def presentation(self, names=("age_over_18",), **kwargs):
        args = dict(credential=self.credential, attributes=self.attributes, salts=self.salts, reveal_names=names, verifier_id="service-A", nonce="fresh-challenge-001", holder_private_key=self.holder)
        args.update(kwargs)
        return create_selective_presentation(**args)

    def verify(self, presentation, **kwargs):
        args = dict(trusted_issuer_public_key=raw_public(self.issuer), expected_verifier_id="service-A", expected_nonce="fresh-challenge-001", required_attributes=("age_over_18",), current_time=self.now)
        args.update(kwargs)
        return verify_selective_presentation(presentation, **args)

    def test_reveals_only_requested_attribute(self):
        result = self.verify(self.presentation())
        self.assertTrue(result.accepted)
        self.assertEqual(result.disclosed_names, ("age_over_18",))
        self.assertNotIn("full_name", result.disclosed_names)

    def test_multiple_selected_claims_verify(self):
        result = self.verify(self.presentation(("age_over_18", "country")))
        self.assertTrue(result.accepted)
        self.assertEqual(result.disclosed_names, ("age_over_18", "country"))

    def test_missing_required_claim_rejected(self):
        result = self.verify(self.presentation(("country",)), required_attributes=("age_over_18",))
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "required_claim_missing")

    def test_wrong_verifier_rejected(self):
        result = self.verify(self.presentation(), expected_verifier_id="service-B")
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "wrong_verifier")

    def test_wrong_nonce_rejected(self):
        result = self.verify(self.presentation(), expected_nonce="different")
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "wrong_nonce")

    def test_expired_credential_rejected(self):
        self.assertFalse(self.verify(self.presentation(), current_time=self.now + 101).accepted)

    def test_untrusted_issuer_rejected(self):
        result = self.verify(self.presentation(), trusted_issuer_public_key=raw_public(Ed25519PrivateKey.generate()))
        self.assertFalse(result.accepted)

    def test_tampered_disclosed_value_rejected(self):
        presentation = self.presentation()
        disclosure = replace(presentation.disclosures[0], value=False)
        self.assertFalse(self.verify(replace(presentation, disclosures=(disclosure,))).accepted)

    def test_tampered_holder_signature_rejected(self):
        presentation = self.presentation()
        altered = replace(presentation, holder_signature_b64=base64.b64encode(secrets.token_bytes(64)).decode())
        self.assertFalse(self.verify(altered).accepted)

    def test_other_holder_key_cannot_create_presentation(self):
        with self.assertRaises(ValueError):
            self.presentation(holder_private_key=Ed25519PrivateKey.generate())

    def test_wrong_salt_rejected(self):
        presentation = self.presentation()
        disclosure = replace(presentation.disclosures[0], salt_b64=base64.b64encode(secrets.token_bytes(32)).decode())
        self.assertFalse(self.verify(replace(presentation, disclosures=(disclosure,))).accepted)

    def test_pairwise_reference_stable_within_context(self):
        secret = secrets.token_bytes(32)
        self.assertEqual(derive_contextual_reference(secret, "service-A"), derive_contextual_reference(secret, "service-A"))

    def test_pairwise_reference_differs_across_contexts(self):
        secret = secrets.token_bytes(32)
        self.assertNotEqual(derive_contextual_reference(secret, "service-A"), derive_contextual_reference(secret, "service-B"))

    def test_pairwise_reference_differs_across_secrets(self):
        self.assertNotEqual(derive_contextual_reference(secrets.token_bytes(32), "service-A"), derive_contextual_reference(secrets.token_bytes(32), "service-A"))

    def test_short_secret_rejected(self):
        with self.assertRaises(ValueError):
            derive_contextual_reference(b"short", "service-A")


if __name__ == "__main__":
    unittest.main()
