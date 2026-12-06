import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.cpie021 import create_archive_witness_attestation
from gilts_continuity.cpie024 import WitnessDiversityPolicy, WitnessTrustProfile, assess_witness_diversity
from gilts_continuity.tree_head import create_signed_tree_head

class CPIE024Tests(unittest.TestCase):
    def setUp(self):
        self.publisher = Ed25519PrivateKey.generate()
        self.publisher_keys = {"pub": self.publisher.public_key().public_bytes_raw()}
        self.keys = {f"w{i}": Ed25519PrivateKey.generate() for i in range(3)}
        self.trusted = {k: v.public_key().public_bytes_raw() for k, v in self.keys.items()}
        self.identity, self.purpose = "synthetic-id", "synthetic-purpose"
        self.commitment, self.challenge, self.now = "ab" * 32, "fresh-nonce", 2_000_000_000
        self.head = create_signed_tree_head(identity_ref=self.identity, tree_size=4,
            root_digest="cd" * 32, timestamp=self.now - 5, key_id="pub", private_key=self.publisher)
        self.items = [create_archive_witness_attestation(identity_ref=self.identity,
            purpose_context=self.purpose, archive_commitment_sha256=self.commitment,
            challenge=self.challenge, issued_at=self.now - 2, expires_at=self.now + 60,
            witness_id=wid, tree_head=self.head, private_key=self.keys[wid]) for wid in self.keys]
        self.profiles = {
            "w0": WitnessTrustProfile("w0", "org-a", "admin-a", "infra-a", "jur-a"),
            "w1": WitnessTrustProfile("w1", "org-b", "admin-b", "infra-b", "jur-b"),
            "w2": WitnessTrustProfile("w2", "org-c", "admin-c", "infra-c", "jur-c")}

    def assess(self, profiles=None, policy=None, items=None):
        return assess_witness_diversity(self.items if items is None else items,
            self.trusted, self.publisher_keys, self.profiles if profiles is None else profiles,
            expected_identity_ref=self.identity, expected_purpose_context=self.purpose,
            expected_archive_commitment_sha256=self.commitment, expected_challenge=self.challenge,
            now=self.now, required_quorum=2, consistency_proofs={},
            policy=policy or WitnessDiversityPolicy())

    def test_independent_declared_domains_pass_but_residual_risk_remains(self):
        result = self.assess()
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "declared_diversity_policy_satisfied")
        self.assertEqual(result.eclipse_risk, "residual_unquantified")
        self.assertEqual(result.distinct_infrastructure_domains, 3)

    def test_many_ids_under_one_operator_fail_diversity(self):
        profiles = {wid: WitnessTrustProfile(wid, "same-org", "same-admin", "same-cloud", "same-jur")
                    for wid in self.keys}
        result = self.assess(profiles)
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_witness_diversity")
        self.assertEqual(result.distinct_organizations, 1)

    def test_organization_concentration_cap_is_enforced(self):
        profiles = dict(self.profiles)
        profiles["w2"] = WitnessTrustProfile("w2", "org-a", "admin-c", "infra-c", "jur-c")
        result = self.assess(profiles, WitnessDiversityPolicy(maximum_per_organization=1))
        self.assertFalse(result.accepted)

    def test_missing_profile_fails_closed(self):
        result = self.assess({"w0": self.profiles["w0"]})
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "witness_trust_profile_missing")

    def test_invalid_or_insufficient_quorum_fails_before_diversity(self):
        result = self.assess(items=[])
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "base_checkpoint_verification_failed")

    def test_thresholds_are_configurable(self):
        policy = WitnessDiversityPolicy(minimum_organizations=3,
            minimum_administration_domains=3, minimum_infrastructure_domains=3,
            minimum_jurisdictions=3)
        result = self.assess(policy=policy)
        self.assertTrue(result.accepted)
        self.assertEqual(result.distinct_jurisdictions, 3)

if __name__ == "__main__":
    unittest.main()
