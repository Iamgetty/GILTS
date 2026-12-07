import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.gossip import (
    create_gossip_observation, reconcile_observations,
)
from gilts_continuity.merkle import tree_hash, consistency_proof


class CPIE013GossipTests(unittest.TestCase):
    def setUp(self):
        self.identity = "GILTS-SYNTHETIC-GOSSIP-01"
        self.challenge = "fresh-gossip-challenge-2026-01"
        self.publisher = Ed25519PrivateKey.generate()
        self.peers = {f"peer-{i}": Ed25519PrivateKey.generate() for i in range(3)}
        self.trusted_peers = {
            name: key.public_key().public_bytes_raw()
            for name, key in self.peers.items()
        }
        self.trusted_publishers = {
            "publisher": self.publisher.public_key().public_bytes_raw()
        }

    def head(self, leaves, timestamp=100):
        from gilts_continuity.tree_head import create_signed_tree_head
        return create_signed_tree_head(
            identity_ref=self.identity, tree_size=len(leaves),
            root_digest=tree_hash(leaves), timestamp=timestamp,
            key_id="publisher", private_key=self.publisher,
        )

    def observation(self, peer, head, challenge=None):
        return create_gossip_observation(
            peer_id=peer, challenge=challenge or self.challenge, head=head,
            private_key=self.peers[peer],
        )

    def reconcile(self, items, proof=None):
        return reconcile_observations(
            items, self.trusted_peers, self.trusted_publishers,
            expected_identity_ref=self.identity,
            expected_challenge=self.challenge,
            consistency_proof=proof,
        )

    def test_equal_authenticated_heads_reconcile(self):
        head = self.head([b"a", b"b"])
        result = self.reconcile([
            self.observation("peer-0", head),
            self.observation("peer-1", head),
        ])
        self.assertEqual(result.status, "same_authenticated_head")

    def test_same_size_different_signed_roots_are_fork(self):
        left = self.head([b"a", b"b"])
        right = self.head([b"x", b"y"])
        result = self.reconcile([
            self.observation("peer-0", left),
            self.observation("peer-1", right),
        ])
        self.assertEqual(result.status, "authenticated_fork")
        self.assertEqual(len(result.observations), 2)

    def test_prefix_extension_requires_and_accepts_merkle_proof(self):
        old = [b"a", b"b"]
        new = old + [b"c", b"d", b"e"]
        result_missing = self.reconcile([
            self.observation("peer-0", self.head(old)),
            self.observation("peer-1", self.head(new)),
        ])
        self.assertEqual(result_missing.status, "insufficient_evidence")
        proof = consistency_proof(len(old), new)
        result = self.reconcile([
            self.observation("peer-0", self.head(old)),
            self.observation("peer-1", self.head(new)),
        ], proof)
        self.assertEqual(result.status, "same_history_extended")

    def test_invalid_consistency_proof_does_not_choose_winner(self):
        old = [b"a", b"b"]
        new = old + [b"c"]
        result = self.reconcile([
            self.observation("peer-0", self.head(old)),
            self.observation("peer-1", self.head(new)),
        ], ["00" * 32])
        self.assertEqual(result.status, "inconsistent_history")

    def test_stale_challenge_replay_is_rejected(self):
        head = self.head([b"a"])
        result = self.reconcile([
            self.observation("peer-0", head, "old-challenge"),
            self.observation("peer-1", head, "old-challenge"),
        ])
        self.assertEqual(result.status, "insufficient_evidence")

    def test_unknown_peer_is_not_trusted(self):
        head = self.head([b"a"])
        item = self.observation("peer-0", head)
        result = self.reconcile([item, self.observation("peer-1", head)])
        # Removing peer-0's trust makes only one valid report remain.
        trust = {"peer-1": self.trusted_peers["peer-1"]}
        from gilts_continuity.gossip import reconcile_observations
        result = reconcile_observations(
            [item, self.observation("peer-1", head)], trust,
            self.trusted_publishers, expected_identity_ref=self.identity,
            expected_challenge=self.challenge,
        )
        self.assertEqual(result.status, "insufficient_evidence")

    def test_fork_is_detected_even_when_other_checkpoint_sizes_are_present(self):
        older = self.head([b"a", b"b"])
        fork_a = self.head([b"a", b"x", b"y"])
        fork_b = self.head([b"a", b"m", b"n"])
        result = self.reconcile([
            self.observation("peer-0", older),
            self.observation("peer-1", fork_a),
            self.observation("peer-2", fork_b),
        ])
        self.assertEqual(result.status, "authenticated_fork")
        self.assertEqual(len(result.observations), 3)

    def test_larger_checkpoint_is_not_automatically_selected(self):
        old = [b"a", b"b"]
        new = old + [b"c"]
        result = self.reconcile([
            self.observation("peer-0", self.head(old)),
            self.observation("peer-1", self.head(new)),
        ])
        self.assertEqual(result.status, "insufficient_evidence")
        self.assertEqual(len(result.observations), 2)


if __name__ == "__main__":
    unittest.main()
