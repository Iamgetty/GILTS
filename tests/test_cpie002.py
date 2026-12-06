import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from gilts_continuity.distributed import create_rotation_proof, verify_rotation_proof, create_witness_attestation, verify_witness_quorum, find_checkpoint_conflicts

def raw_public(key):
    return key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)

class Cpie002Tests(unittest.TestCase):
    def test_dual_signed_key_rotation(self):
        old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        proof = create_rotation_proof("SYNTH-IDENTITY-1", 1, old, new)
        self.assertTrue(verify_rotation_proof(proof, raw_public(old), "SYNTH-IDENTITY-1", 1))
        self.assertFalse(verify_rotation_proof(proof, raw_public(Ed25519PrivateKey.generate()), "SYNTH-IDENTITY-1", 1))
        self.assertFalse(verify_rotation_proof(proof, raw_public(old), "SYNTH-IDENTITY-1", 2))
    def test_rotation_rejects_wrong_identity(self):
        old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        proof = create_rotation_proof("ID-A", 1, old, new)
        self.assertFalse(verify_rotation_proof(proof, raw_public(old), "ID-B", 1))
    def test_witness_quorum_accepts_distinct_trusted_witnesses(self):
        keys = {f"W{i}": Ed25519PrivateKey.generate() for i in range(3)}
        trusted = {name: raw_public(key) for name, key in keys.items()}
        items = [create_witness_attestation("ID-1", 8, "HEAD-A", name, key) for name, key in keys.items()]
        result = verify_witness_quorum(items, trusted, 2)
        self.assertTrue(result.accepted)
        self.assertEqual(len(result.valid_witnesses), 3)
    def test_quorum_rejects_unknown_witness(self):
        key = Ed25519PrivateKey.generate()
        item = create_witness_attestation("ID-1", 8, "HEAD-A", "W1", key)
        self.assertFalse(verify_witness_quorum([item], {}, 1).accepted)
    def test_quorum_requires_same_checkpoint(self):
        keys = {f"W{i}": Ed25519PrivateKey.generate() for i in range(2)}
        trusted = {name: raw_public(key) for name, key in keys.items()}
        items = [create_witness_attestation("ID-1", 8, head, name, keys[name]) for name, head in [("W0","HEAD-A"),("W1","HEAD-B")]]
        self.assertFalse(verify_witness_quorum(items, trusted, 2).accepted)
    def test_conflicting_heads_are_detected(self):
        keys = {f"W{i}": Ed25519PrivateKey.generate() for i in range(2)}
        items = [create_witness_attestation("ID-1", 8, head, name, keys[name]) for name, head in [("W0","HEAD-A"),("W1","HEAD-B")]]
        self.assertEqual(find_checkpoint_conflicts(items), {("ID-1",8):("HEAD-A","HEAD-B")})

if __name__ == "__main__":
    unittest.main()
