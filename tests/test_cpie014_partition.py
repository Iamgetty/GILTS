import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.partition import (
    create_causal_event, reconcile_partition_histories,
)


class CPIE014PartitionTests(unittest.TestCase):
    def setUp(self):
        self.identity = "GILTS-SYNTHETIC-PARTITION-01"
        self.keys = {
            "alpha": Ed25519PrivateKey.generate(),
            "beta": Ed25519PrivateKey.generate(),
            "gamma": Ed25519PrivateKey.generate(),
        }
        self.trusted = {
            (domain, "key-1"): key.public_key().public_bytes_raw()
            for domain, key in self.keys.items()
        }

    def event(self, domain, sequence, parents=(), payload=b"synthetic"):
        return create_causal_event(
            identity_ref=self.identity, domain_id=domain,
            sequence=sequence, parents=parents, payload=payload,
            key_id="key-1", private_key=self.keys[domain],
        )

    def merge(self, *replicas):
        return reconcile_partition_histories(
            replicas, self.trusted, expected_identity_ref=self.identity,
        )

    def test_partition_histories_union_after_reconnection(self):
        root = self.event("alpha", 1)
        alpha = self.event("alpha", 2, [root.event_id], b"alpha-update")
        beta = self.event("beta", 1, [root.event_id], b"beta-update")
        result = self.merge([root, alpha], [root, beta])
        self.assertEqual(result.status, "reconciled_with_concurrency")
        self.assertEqual(len(result.events), 3)
        self.assertTrue(result.concurrent_pairs)

    def test_no_majority_or_latest_timestamp_selects_a_branch(self):
        root = self.event("alpha", 1)
        branch_a = self.event("alpha", 2, [root.event_id], b"branch-a")
        branch_b = self.event("alpha", 2, [root.event_id], b"branch-b")
        result = self.merge([root, branch_a], [root, branch_b, branch_b])
        self.assertEqual(result.status, "authenticated_domain_fork")
        self.assertEqual(len(result.events), 3)
        self.assertEqual(len(result.forks), 1)

    def test_missing_parent_is_reported_not_discarded(self):
        root = self.event("alpha", 1)
        child = self.event("beta", 1, ["a" * 64], b"child")
        result = self.merge([root, child])
        self.assertEqual(result.status, "incomplete_history")
        self.assertEqual(result.missing_parents, ("a" * 64,))
        self.assertEqual(len(result.events), 2)

    def test_linear_history_reconciles(self):
        first = self.event("alpha", 1)
        second = self.event("alpha", 2, [first.event_id])
        third = self.event("beta", 1, [second.event_id])
        result = self.merge([first, second], [second, third])
        self.assertEqual(result.status, "reconciled_linear_history")
        self.assertEqual(len(result.events), 3)

    def test_duplicate_replica_delivery_does_not_duplicate_events(self):
        root = self.event("alpha", 1)
        result = self.merge([root], [root, root], [root])
        self.assertEqual(result.status, "reconciled_linear_history")
        self.assertEqual(len(result.events), 1)

    def test_foreign_identity_event_is_rejected(self):
        foreign = create_causal_event(
            identity_ref="OTHER-IDENTITY", domain_id="alpha",
            sequence=1, parents=(), payload=b"foreign",
            key_id="key-1", private_key=self.keys["alpha"],
        )
        result = self.merge([foreign])
        self.assertEqual(result.status, "insufficient_evidence")
        self.assertEqual(len(result.events), 0)
        self.assertIn("Rejected observations: 1", result.explanation)

    def test_empty_evidence_is_not_misreported_as_reconstructed(self):
        result = self.merge([], [])
        self.assertEqual(result.status, "insufficient_evidence")
        self.assertEqual(result.events, ())

    def test_concurrent_updates_are_not_ordered_as_conflicts(self):
        root = self.event("alpha", 1)
        left = self.event("beta", 1, [root.event_id], b"left")
        right = self.event("gamma", 1, [root.event_id], b"right")
        result = self.merge([root, left], [root, right])
        self.assertEqual(result.status, "reconciled_with_concurrency")
        self.assertEqual(len(result.concurrent_pairs), 1)


if __name__ == "__main__":
    unittest.main()
