import unittest
from dataclasses import replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.reconstruction import (
    create_evidence_fragment, digest_claim, reconstruct_evidence,
)


def raw_public(key):
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


class Cpie004ReconstructionTests(unittest.TestCase):
    def setUp(self):
        self.identity = "SYNTHETIC-IDENTITY-004"
        self.epoch = 7
        self.now = 1_800_000_100
        self.keys = {f"A{i}": Ed25519PrivateKey.generate() for i in range(5)}
        self.trusted = {name: raw_public(key) for name, key in self.keys.items()}
        self.policy = {"enrollment": 2, "continuity": 2}

    def fragment(self, issuer, kind, claim, sequence=1):
        return create_evidence_fragment(
            identity_ref=self.identity,
            identity_epoch=self.epoch,
            evidence_type=kind,
            claim_digest_value=digest_claim(claim),
            issuer_id=issuer,
            sequence=sequence,
            issued_at=self.now - 10,
            expires_at=self.now + 100,
            issuer_private_key=self.keys[issuer],
        )

    def report(self, fragments, **overrides):
        args = dict(
            expected_identity_ref=self.identity,
            expected_identity_epoch=self.epoch,
            trusted_issuers=self.trusted,
            required_quorums=self.policy,
            current_time=self.now,
        )
        args.update(overrides)
        return reconstruct_evidence(fragments, **args)

    def complete_bundle(self):
        return [
            self.fragment("A0", "enrollment", {"status": "verified"}),
            self.fragment("A1", "enrollment", {"status": "verified"}),
            self.fragment("A2", "continuity", {"state": "active"}),
            self.fragment("A3", "continuity", {"state": "active"}),
        ]

    def test_reconstructs_minimum_claim_digest_view(self):
        report = self.report(self.complete_bundle())
        self.assertTrue(report.accepted)
        self.assertEqual({c.evidence_type for c in report.claims}, {"enrollment", "continuity"})
        self.assertTrue(all(c.supporting_count == 2 for c in report.claims))

    def test_missing_category_is_not_filled_by_other_evidence(self):
        report = self.report(self.complete_bundle()[:2])
        self.assertFalse(report.accepted)
        self.assertEqual(report.missing_types, ("continuity",))

    def test_two_quorum_backed_claims_are_conflict(self):
        fragments = self.complete_bundle() + [
            self.fragment("A0", "continuity", {"state": "suspended"}, sequence=2),
            self.fragment("A1", "continuity", {"state": "suspended"}, sequence=2),
        ]
        report = self.report(fragments)
        self.assertFalse(report.accepted)
        self.assertEqual(report.conflicts, ("continuity",))

    def test_single_dissenting_issuer_is_reported_not_selected_as_quorum(self):
        fragments = self.complete_bundle() + [
            self.fragment("A4", "continuity", {"state": "suspended"})
        ]
        report = self.report(fragments)
        self.assertTrue(report.accepted)
        self.assertEqual(report.dissenting_types, ("continuity",))

    def test_revoked_issuer_does_not_count(self):
        report = self.report(
            self.complete_bundle(), revoked_issuers=frozenset({"A0"})
        )
        self.assertFalse(report.accepted)
        self.assertEqual(report.missing_types, ("enrollment",))

    def test_unknown_issuer_does_not_count(self):
        fragment = self.fragment("A0", "enrollment", {"status": "verified"})
        report = self.report([fragment], trusted_issuers={})
        self.assertFalse(report.accepted)

    def test_wrong_identity_or_epoch_is_rejected(self):
        fragment = self.fragment("A0", "enrollment", {"status": "verified"})
        wrong_identity = replace(fragment, identity_ref="OTHER")
        report = self.report([wrong_identity], required_quorums={"enrollment": 1})
        self.assertFalse(report.accepted)
        self.assertIn("identity", report.rejected_fragments[0])

    def test_expired_fragment_is_rejected(self):
        fragment = self.fragment("A0", "enrollment", {"status": "verified"})
        expired = replace(fragment, expires_at=self.now - 1)
        report = self.report([expired], required_quorums={"enrollment": 1})
        self.assertFalse(report.accepted)

    def test_tampered_digest_fails_signature(self):
        fragment = self.fragment("A0", "enrollment", {"status": "verified"})
        altered = replace(fragment, claim_digest="f" * 64)
        report = self.report([altered], required_quorums={"enrollment": 1})
        self.assertFalse(report.accepted)

    def test_issuer_equivocation_is_excluded_from_quorum(self):
        fragments = self.complete_bundle() + [
            self.fragment("A0", "continuity", {"state": "active"}, sequence=1),
            self.fragment("A0", "continuity", {"state": "suspended"}, sequence=2),
        ]
        report = self.report(
            fragments, required_quorums={"enrollment": 2, "continuity": 3}
        )
        self.assertFalse(report.accepted)
        self.assertEqual(report.missing_types, ("continuity",))

    def test_duplicate_same_issuer_same_claim_does_not_increase_quorum(self):
        fragment = self.fragment("A0", "enrollment", {"status": "verified"})
        report = self.report(
            [fragment, fragment], required_quorums={"enrollment": 2}
        )
        self.assertFalse(report.accepted)

    def test_claim_digest_is_deterministic(self):
        self.assertEqual(digest_claim({"a": 1, "b": 2}), digest_claim({"b": 2, "a": 1}))


if __name__ == "__main__":
    unittest.main()
