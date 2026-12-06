# Continuity prototype — CPIE-001

This milestone implements synthetic identity-state transitions under the CPIE-001 draft protocol.

## Run
```bash
python -m pip install -e .
python -m gilts_continuity
python -m unittest discover -s tests -v
python experiments/continuity_benchmark.py
```

## Cryptographic construction
- Canonical JSON serialization with non-finite numbers rejected.
- SHA-256 digest for each transition body.
- Ed25519 signature over the digest.
- Previous-record digest link and monotonically increasing sequence.
- Rotating context-specific demonstration pseudonym.
- Verification against an independently supplied enrolled public key.

**Trust boundary:** if the verifier does not independently supply the enrolled public key, the first record's embedded key is self-asserted. That checks chain consistency but does not prove a real-world identity. The prototype has no enrollment authority, secure key custody, revocation, recovery, checkpoint freshness, fork detection, zero-knowledge proofs or production policy enforcement.

All examples are synthetic. No DNA, telecom, location or real device data is collected.
