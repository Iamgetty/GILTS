# CPIE-002 — Independent-System Continuity

**Version:** 0.1-draft  
**Status:** Synthetic research protocol; not standardized or production-ready

## 1. Scope
CPIE-002 adds dual-signed key succession, witness attestations over checkpoints, and detection of conflicting checkpoint heads. It does not define global consensus or real-world identity enrollment.

## 2. Key succession
A rotation proof binds protocol identifier, identity reference, monotonic rotation sequence, SHA-256 fingerprint of the currently trusted public key, old public key and successor public key. Both Ed25519 keys sign the same canonical payload. Verification requires the old key to equal the verifier's current trusted key, expected identity and sequence to match, fingerprint to match, and both signatures to verify.

The verifier separately enforces expiry, revocation, policy and enrollment. A valid proof does not bypass those controls.

## 3. Lost-key recovery
Ordinary rotation requires the old key. If it is unavailable, a separate recovery policy is required. Candidate designs include threshold recovery keys or pre-enrolled recovery authorities. CPIE-002 v0.1 does not implement one.

## 4. Witness attestation
A witness signs the tuple (protocol, identity_ref, checkpoint_size, head_digest). The verifier obtains the witness trust set independently, rejects unknown or invalid signatures, counts distinct witness identifiers, requires all counted signatures to bind the same tuple, and compares the count with a configured threshold. Duplicate identifiers must not increase quorum. Distinct identifiers must represent genuinely independent entities under deployment governance.

## 5. Fork observation
For the same identity_ref and checkpoint_size, more than one observed head_digest is a conflict. CPIE-002 reports competing heads and does not select a canonical branch.

## 6. Security properties sought
- Authorized key succession under a currently trusted key.
- Proof of possession of successor private key.
- Evidence that a configured number of trusted witnesses signed one checkpoint.
- Detection of observed same-version conflicting heads.

## 7. Non-properties
CPIE-002 does not prove key ownership by a human without identity proofing, witness honesty/independence, global consensus, truth of underlying events, absence of hidden forks, or history availability/recoverability.

## 8. Encoding
Prototype uses sorted-key compact UTF-8 JSON and Ed25519. Standardization requires canonical encoding, domain separation, version negotiation, algorithm agility and test vectors.

## 9. Privacy
Witness attestations may expose identity references, checkpoint timing and participation patterns. Production design must assess pairwise references, selective disclosure, retention, access policy and correlation risk.

## 10. Prototype status
Python module implements dual-signed rotation proofs, witness signature validation, distinct-witness quorum counting and observed fork reporting. It does not persist witness state or implement gossip, consensus, recovery, revocation or hardware-backed key custody.
