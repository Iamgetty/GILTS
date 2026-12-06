import unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.cpie025 import (
    NetworkPathPolicy, create_network_path_observation,
    assess_network_path_diversity,
)

class CPIE025Tests(unittest.TestCase):
    def setUp(self):
        self.keys = {f"o{i}": Ed25519PrivateKey.generate() for i in range(3)}
        self.trusted = {k: v.public_key().public_bytes_raw() for k, v in self.keys.items()}
        self.root = "ab" * 32
        self.now = 2_000_000_000
        self.items = [
            self.make("o0", "ingress-a", ("as-a", "ix-a", "as-x")),
            self.make("o1", "ingress-b", ("as-b", "ix-b", "as-y")),
            self.make("o2", "ingress-c", ("as-c", "ix-c", "as-z")),
        ]

    def make(self, observer, ingress, path):
        return create_network_path_observation(
            checkpoint_ref="synthetic-checkpoint", checkpoint_root_sha256=self.root,
            challenge="fresh-challenge", observer_id=observer, ingress_domain=ingress,
            path_domains=path, observed_at=self.now - 2, expires_at=self.now + 60,
            private_key=self.keys[observer])

    def assess(self, items=None, policy=None):
        return assess_network_path_diversity(self.items if items is None else items,
            self.trusted, expected_checkpoint_ref="synthetic-checkpoint",
            expected_checkpoint_root_sha256=self.root, expected_challenge="fresh-challenge",
            now=self.now, policy=policy or NetworkPathPolicy())

    def test_disjoint_declared_paths_pass_with_explicit_limitation(self):
        result = self.assess()
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "declared_path_diversity_satisfied")
        self.assertIn("do not prove actual packet routes", result.explanation)

    def test_shared_path_dependency_is_reported(self):
        items = [self.make("o0", "ingress-a", ("as-a", "ix-shared", "as-x")),
                 self.make("o1", "ingress-b", ("as-b", "ix-shared", "as-y"))]
        result = self.assess(items, NetworkPathPolicy(maximum_shared_domains_per_pair=0))
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "shared_path_dependency_detected")
        self.assertEqual(result.maximum_pairwise_shared_domains, 1)

    def test_same_ingress_domain_fails(self):
        items = [self.make("o0", "same-ingress", ("as-a", "as-x")),
                 self.make("o1", "same-ingress", ("as-b", "as-y"))]
        result = self.assess(items)
        self.assertEqual(result.status, "insufficient_ingress_diversity")

    def test_stale_or_wrong_challenge_observation_rejected(self):
        stale = replace(self.items[0], expires_at=self.now)
        result = self.assess([stale, self.items[1]])
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_fresh_observation_quorum")

    def test_wrong_checkpoint_scope_rejected(self):
        wrong = self.make("o0", "ingress-a", ("as-a", "as-x"))
        wrong = replace(wrong, checkpoint_ref="other-checkpoint")
        result = self.assess([wrong, self.items[1]])
        self.assertFalse(result.accepted)

    def test_duplicate_observer_does_not_increase_quorum(self):
        result = self.assess([self.items[0], self.items[0], self.items[1]])
        self.assertEqual(result.status, "duplicate_observer_id")
        self.assertFalse(result.accepted)

    def test_tampered_path_signature_rejected(self):
        tampered = replace(self.items[0], path_domains=("as-evil", "as-x"))
        result = self.assess([tampered, self.items[1]])
        self.assertFalse(result.accepted)

    def test_identical_paths_fail_distinct_path_threshold(self):
        items = [self.make("o0", "ingress-a", ("as-a", "as-x")),
                 self.make("o1", "ingress-b", ("as-a", "as-x"))]
        result = self.assess(items)
        self.assertEqual(result.status, "insufficient_distinct_paths")

if __name__ == "__main__":
    unittest.main()
