import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.rollback import WitnessFloorStore, verify_floor_quorum


class CPIE012WitnessFloorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.keys = {f"w{i}": Ed25519PrivateKey.generate() for i in range(3)}
        self.trusted = {
            name: key.public_key().public_bytes_raw()
            for name, key in self.keys.items()
        }
        self.stores = {
            name: WitnessFloorStore(self.root / f"{name}.db", name, key)
            for name, key in self.keys.items()
        }
        self.identity = "GILTS-SYNTHETIC-ROLLBACK-1"
        self.challenge_value = "fresh-challenge-0001"

    def tearDown(self):
        self.temp.cleanup()

    def advance_all(self, size, head):
        return [
            store.advance(self.identity, size, head, consistency_verified=True)
            for store in self.stores.values()
        ]

    def receipts(self, names=("w0", "w1", "w2"), challenge=None):
        challenge = challenge or self.challenge_value
        return [
            self.stores[name].challenge(self.identity, challenge)
            for name in names
        ]

    def verify(self, receipts=None, **kwargs):
        return verify_floor_quorum(
            self.receipts() if receipts is None else receipts,
            self.trusted,
            expected_identity_ref=self.identity,
            expected_challenge=self.challenge_value,
            required_quorum=2,
            local_size=kwargs.get("local_size", 5),
            local_head_digest=kwargs.get("local_head_digest", "root-5"),
        )

    def test_quorum_matches_local_trusted_floor(self):
        self.advance_all(5, "root-5")
        result = self.verify()
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "trusted_floor_matches")
        self.assertEqual(result.valid_witnesses, ("w0", "w1", "w2"))

    def test_newer_external_floor_detects_restored_local_snapshot(self):
        self.advance_all(5, "root-5")
        self.advance_all(9, "root-9")
        result = self.verify(local_size=5, local_head_digest="root-5")
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "local_state_rollback_suspected")

    def test_old_or_forked_checkpoint_cannot_advance_witness_floor(self):
        self.advance_all(5, "root-5")
        self.assertEqual(
            self.stores["w0"].advance(self.identity, 4, "root-4", consistency_verified=True),
            "stale_checkpoint",
        )
        self.assertEqual(
            self.stores["w0"].advance(self.identity, 5, "fork", consistency_verified=True),
            "fork_detected",
        )

    def test_unverified_extension_cannot_advance_floor(self):
        self.assertEqual(
            self.stores["w0"].advance(self.identity, 5, "root-5", consistency_verified=False),
            "consistency_not_verified",
        )
        self.assertIsNone(self.stores["w0"].challenge(self.identity, self.challenge_value))

    def test_stale_challenge_response_rejected(self):
        self.advance_all(5, "root-5")
        stale = self.receipts(challenge="old-challenge")
        result = self.verify(receipts=stale)
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_matching_fresh_witness_quorum")

    def test_duplicate_witness_cannot_count_twice(self):
        self.advance_all(5, "root-5")
        receipt = self.stores["w0"].challenge(self.identity, self.challenge_value)
        result = self.verify(receipts=[receipt, receipt])
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_matching_fresh_witness_quorum")

    def test_tampered_receipt_rejected(self):
        self.advance_all(5, "root-5")
        receipt = self.stores["w0"].challenge(self.identity, self.challenge_value)
        from dataclasses import replace
        tampered = replace(receipt, checkpoint_size=6)
        result = self.verify(receipts=[tampered, *self.receipts(("w1",))])
        self.assertFalse(result.accepted)

    def test_unknown_witness_rejected(self):
        self.advance_all(5, "root-5")
        receipt = self.stores["w0"].challenge(self.identity, self.challenge_value)
        from dataclasses import replace
        unknown = replace(receipt, witness_id="unknown")
        result = self.verify(receipts=[unknown, self.stores["w1"].challenge(self.identity, self.challenge_value)])
        self.assertFalse(result.accepted)

    def test_witness_behind_local_state_detected(self):
        self.advance_all(5, "root-5")
        self.stores["w0"].advance(self.identity, 6, "root-6", consistency_verified=True)
        result = self.verify(local_size=6, local_head_digest="root-6")
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "insufficient_matching_fresh_witness_quorum")

    def test_same_size_conflicting_floor_rejected(self):
        self.advance_all(5, "root-5")
        result = self.verify(local_size=5, local_head_digest="different-root")
        self.assertFalse(result.accepted)
        self.assertEqual(result.status, "same_size_checkpoint_conflict")

    def test_sqlite_floor_survives_process_reopen(self):
        self.advance_all(5, "root-5")
        reopened = WitnessFloorStore(self.root / "w0.db", "w0", self.keys["w0"])
        receipt = reopened.challenge(self.identity, self.challenge_value)
        self.assertEqual(receipt.checkpoint_size, 5)

    def test_one_restored_witness_is_outvoted_by_two_current_witnesses(self):
        self.advance_all(5, "root-5")
        backup = self.root / "w0-backup.db"
        shutil.copy2(self.root / "w0.db", backup)
        self.advance_all(9, "root-9")
        # Restore only one witness's old database snapshot.
        shutil.copy2(backup, self.root / "w0.db")
        self.stores["w0"] = WitnessFloorStore(self.root / "w0.db", "w0", self.keys["w0"])
        result = self.verify(local_size=9, local_head_digest="root-9")
        self.assertTrue(result.accepted)
        self.assertEqual(result.valid_witnesses, ("w1", "w2"))

    def test_two_restored_witnesses_can_fool_a_two_of_three_quorum(self):
        self.advance_all(5, "root-5")
        backups = {name: self.root / f"{name}-backup.db" for name in ("w0", "w1")}
        for name, path in backups.items():
            shutil.copy2(self.root / f"{name}.db", path)
        self.advance_all(9, "root-9")
        for name, path in backups.items():
            shutil.copy2(path, self.root / f"{name}.db")
            self.stores[name] = WitnessFloorStore(self.root / f"{name}.db", name, self.keys[name])
        result = self.verify(local_size=5, local_head_digest="root-5")
        self.assertTrue(result.accepted)
        self.assertEqual(result.status, "trusted_floor_matches")
        # This is an explicit adversarial limitation: the quorum assumption failed.
