import unittest

try:
    import anoncreds  # noqa: F401
except ImportError:
    anoncreds = None

from experiments.cpie006_anoncreds_predicate import run_synthetic_age_predicate


@unittest.skipIf(anoncreds is None, "install the optional anoncreds extra")
class AnonCredsPredicateIntegrationTests(unittest.TestCase):
    def test_true_predicate_verifies_without_revealing_age(self):
        result = run_synthetic_age_predicate(age_years=25, threshold=18)
        self.assertTrue(result["verified"])
        self.assertTrue(result["predicate_referent_present"])
        self.assertEqual(result["revealed_attributes"], {})

    def test_false_predicate_cannot_be_presented(self):
        # AnonCreds must refuse to construct a proof for an unsatisfied predicate.
        with self.assertRaises(Exception):
            run_synthetic_age_predicate(age_years=16, threshold=18)


if __name__ == "__main__":
    unittest.main()
