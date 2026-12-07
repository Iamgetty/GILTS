import unittest
from dataclasses import replace
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.claim_conflicts import create_claim_assertion, reconcile_claims

class CPIE015ClaimConflictTests(unittest.TestCase):
    def setUp(self):
        self.identity = "GILTS-SYNTHETIC-CPIE015"
        self.keys = {name: Ed25519PrivateKey.generate() for name in ("issuer-a", "issuer-b", "correction-office")}
        self.trusted = {(name, "key-1"): key.public_key().public_bytes_raw() for name, key in self.keys.items()}
        self.authorities = {"legal_name": {"correction-office"}}

    def claim(self, issuer, value, **kwargs):
        return create_claim_assertion(identity_ref=self.identity, subject_ref="subject-001", claim_type="legal_name", value_digest=hashlib.sha256(value.encode()).hexdigest(), issuer_id=issuer, key_id="key-1", private_key=self.keys[issuer], **kwargs)

    def reconcile(self, *items, authorities=None):
        return reconcile_claims(items, self.trusted, self.authorities if authorities is None else authorities, expected_identity_ref=self.identity)

    def test_authorized_correction_supersedes_exact_prior_assertion(self):
        original = self.claim("issuer-a", "old")
        correction = self.claim("correction-office", "new", supersedes=original.assertion_id, correction_reason="verified source correction")
        result = self.reconcile(original, correction).conflicts[0]
        self.assertEqual(result.status, "authorized_correction")
        self.assertEqual(len(result.assertions), 2)
        self.assertEqual(result.authorized_corrections, ((correction.assertion_id, original.assertion_id),))

    def test_unauthorized_issuer_cannot_correct(self):
        original = self.claim("issuer-a", "old")
        attempted = self.claim("issuer-b", "new", supersedes=original.assertion_id, correction_reason="claimed correction")
        self.assertEqual(self.reconcile(original, attempted).conflicts[0].status, "unresolved_conflict")

    def test_missing_correction_authority_does_not_create_winner(self):
        original = self.claim("issuer-a", "old")
        correction = self.claim("correction-office", "new", supersedes=original.assertion_id, correction_reason="correction")
        self.assertEqual(self.reconcile(original, correction, authorities={}).conflicts[0].status, "unresolved_conflict")

    def test_competing_updates_from_different_issuers_remain_unresolved(self):
        result = self.reconcile(self.claim("issuer-a", "a"), self.claim("issuer-b", "b")).conflicts[0]
        self.assertEqual(result.status, "unresolved_conflict")
        self.assertEqual(len(result.assertions), 2)

    def test_same_issuer_competing_values_are_flagged_as_suspected_fork(self):
        result = self.reconcile(self.claim("issuer-a", "a"), self.claim("issuer-a", "b")).conflicts[0]
        self.assertEqual(result.status, "suspected_fork")

    def test_invalid_signature_is_excluded_and_reported(self):
        valid = self.claim("issuer-a", "a")
        tampered = replace(valid, value_digest="0" * 64)
        report = self.reconcile(tampered)
        self.assertEqual(report.conflicts, ())
        self.assertEqual(report.rejected_assertions, (valid.assertion_id,))

    def test_foreign_identity_is_rejected(self):
        foreign = create_claim_assertion(identity_ref="OTHER", subject_ref="subject-001", claim_type="legal_name", value_digest="a" * 64, issuer_id="issuer-a", key_id="key-1", private_key=self.keys["issuer-a"])
        report = self.reconcile(foreign)
        self.assertEqual(report.rejected_assertions, (foreign.assertion_id,))

    def test_exact_value_duplicates_are_retained(self):
        result = self.reconcile(self.claim("issuer-a", "same"), self.claim("issuer-b", "same")).conflicts[0]
        self.assertEqual(result.status, "duplicate_assertion")
        self.assertEqual(len(result.assertions), 2)
        self.assertEqual(len(result.duplicate_groups), 1)

    def test_replay_does_not_duplicate_source_evidence(self):
        assertion = self.claim("issuer-a", "same")
        result = self.reconcile(assertion, assertion).conflicts[0]
        self.assertEqual(len(result.assertions), 1)
        self.assertEqual(result.status, "single_supported_value")

if __name__ == "__main__":
    unittest.main()
