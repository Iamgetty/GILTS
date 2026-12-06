# Continuity prototype — CPIE-001

This milestone implements synthetic identity-state transitions and signed freshness checkpoints.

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
- Signed checkpoint binds chain size and head digest.
- Local guard detects stale checkpoints and same-size conflicting heads; a newer head is accepted only when the caller has verified the chain extension.

**Trust boundary:** if the verifier does not independently supply the enrolled public key, the first record's embedded key is self-asserted. That checks chain consistency but does not prove a real-world identity. The checkpoint guard is in-memory; it does not survive reset and does not provide distributed gossip, consensus or witness comparison. The prototype has no enrollment authority, secure key custody, revocation, recovery, zero-knowledge proofs or production policy enforcement.

All examples are synthetic. No DNA, telecom, location or real device data is collected.
