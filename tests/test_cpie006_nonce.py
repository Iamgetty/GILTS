import unittest
from concurrent.futures import ThreadPoolExecutor

from gilts_continuity.nonce_registry import NonceRegistry, NonceReplayError
from gilts_continuity.predicate import make_predicate_request


def request(*, verifier_id="verifier.example", nonce=b"n" * 32, issued_at=100, expires_at=200):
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


class NonceRegistryTests(unittest.TestCase):
    def test_first_consumption_succeeds_and_second_is_replay(self):
        registry = NonceRegistry()
        challenge = request()
        registry.consume(challenge, 100)
        with self.assertRaises(NonceReplayError):
            registry.consume(challenge, 101)

    def test_same_nonce_is_scoped_to_verifier(self):
        registry = NonceRegistry()
        registry.consume(request(verifier_id="verifier.one"), 100)
        registry.consume(request(verifier_id="verifier.two"), 100)
        self.assertEqual(len(registry), 2)

    def test_expired_request_is_rejected(self):
        registry = NonceRegistry()
        with self.assertRaises(ValueError):
            registry.consume(request(), 200)
        self.assertEqual(len(registry), 0)

    def test_expired_entries_are_pruned(self):
        registry = NonceRegistry()
        registry.consume(request(), 100)
        self.assertEqual(registry.prune(200), 1)
        self.assertEqual(len(registry), 0)

    def test_concurrent_consumption_is_atomic(self):
        registry = NonceRegistry()
        challenge = request()

        def attempt(_):
            try:
                registry.consume(challenge, 100)
                return "accepted"
            except NonceReplayError:
                return "replayed"

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(attempt, range(16)))
        self.assertEqual(outcomes.count("accepted"), 1)
        self.assertEqual(outcomes.count("replayed"), 15)

    def test_request_threshold_change_does_not_make_nonce_reusable(self):
        registry = NonceRegistry()
        first = request()
        second = make_predicate_request(
            credential_type=first.credential_type,
            attribute_name=first.attribute_name,
            operator=first.operator,
            threshold=21,
            verifier_id=first.verifier_id,
            nonce=bytes.fromhex(first.nonce_hex),
            issued_at=first.issued_at,
            expires_at=first.expires_at,
        )
        registry.consume(first, 100)
        with self.assertRaises(NonceReplayError):
            registry.consume(second, 101)


if __name__ == "__main__":
    unittest.main()
