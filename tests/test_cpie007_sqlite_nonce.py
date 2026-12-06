import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from gilts_continuity.nonce_registry import NonceReplayError
from gilts_continuity.predicate import make_predicate_request
from gilts_continuity.sqlite_nonce_registry import SQLiteNonceRegistry


def request(*, verifier_id="verifier.example", nonce=b"z" * 32, issued_at=100, expires_at=200):
    return make_predicate_request(
        credential_type="GILTS.AgeCredential",
        attribute_name="age_years",
        operator=">=",
        threshold=18,
        verifier_id=verifier_id,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
    )


class SQLiteNonceRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "nonces.sqlite3"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_consumption_survives_registry_recreation(self):
        SQLiteNonceRegistry(self.database).consume(request(), 100)
        restarted = SQLiteNonceRegistry(self.database)
        with self.assertRaises(NonceReplayError):
            restarted.consume(request(), 101)

    def test_separate_registry_instances_share_replay_state(self):
        first = SQLiteNonceRegistry(self.database)
        second = SQLiteNonceRegistry(self.database)
        first.consume(request(), 100)
        with self.assertRaises(NonceReplayError):
            second.consume(request(), 101)

    def test_same_nonce_is_scoped_to_verifier(self):
        registry = SQLiteNonceRegistry(self.database)
        registry.consume(request(verifier_id="verifier.one"), 100)
        registry.consume(request(verifier_id="verifier.two"), 100)
        self.assertEqual(len(registry), 2)

    def test_expired_request_is_rejected(self):
        registry = SQLiteNonceRegistry(self.database)
        with self.assertRaises(ValueError):
            registry.consume(request(), 200)
        self.assertEqual(len(registry), 0)

    def test_expired_rows_are_pruned_during_consumption(self):
        registry = SQLiteNonceRegistry(self.database)
        registry.consume(request(), 100)
        registry.consume(request(nonce=b"y" * 32, issued_at=200, expires_at=300), 200)
        self.assertEqual(len(registry), 1)

    def test_explicit_prune_returns_deleted_count(self):
        registry = SQLiteNonceRegistry(self.database)
        registry.consume(request(), 100)
        self.assertEqual(registry.prune(200), 1)
        self.assertEqual(len(registry), 0)

    def test_concurrent_registry_instances_accept_nonce_once(self):
        registries = [SQLiteNonceRegistry(self.database) for _ in range(4)]
        challenge = request()

        def attempt(index):
            try:
                registries[index % len(registries)].consume(challenge, 100)
                return "accepted"
            except NonceReplayError:
                return "replayed"

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(attempt, range(16)))
        self.assertEqual(outcomes.count("accepted"), 1)
        self.assertEqual(outcomes.count("replayed"), 15)

    def test_memory_database_is_rejected(self):
        with self.assertRaises(ValueError):
            SQLiteNonceRegistry(":memory:")


if __name__ == "__main__":
    unittest.main()
