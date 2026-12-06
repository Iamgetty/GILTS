# R033 — Reconciliation of Asynchronous Witness Checkpoints Using Merkle Consistency Proofs

**Research identifier:** R033  
**Protocol workstream:** CPIE-023  
**Status:** Initial synthetic implementation and CPIE-020 integration; 266-test repository CI passed  
**Scope:** Reconcile independently observed publisher-signed tree heads at different sizes

## Abstract

CPIE-021 conservatively rejects witness quorums that attest different tree heads. This prevents an unsafe assumption that a larger tree is necessarily the correct continuation. R033 asks whether the system can accept asynchronous observations when the smaller checkpoints are cryptographically proven prefixes of a unique larger checkpoint. CPIE-023 reuses RFC 9162 consistency proofs to reconcile these observations without majority voting or automatic winner selection.

## Research question

Can GILTS reconcile distinct witness observations at different Merkle tree sizes while preserving fork detection and refusing to infer that a larger checkpoint is valid without cryptographic proof of extension?

## Related work

RFC 9162 separately defines Merkle inclusion and consistency proofs. A consistency proof establishes that a later tree preserves the earlier tree's complete leaf prefix. CPIE-023 reuses this standard primitive; it does not claim to invent append-only logs or consistency proofs. The witness protocol remains distinct from CT gossip, global consensus or peer discovery.

## Model and hypotheses

Each witness signs a CPIE-021 statement binding one archive commitment, identity/purpose scope, challenge, validity interval and publisher-signed tree head. The verifier authenticates every statement, groups roots by tree size, rejects same-size forks, and requires a consistency proof from every smaller distinct checkpoint to the unique largest witnessed checkpoint.

Hypotheses:
1. Different-size witness observations can be reconciled if and only if all smaller authenticated heads are proven prefixes of the candidate target.
2. Same-size conflicting roots must remain unresolved regardless of whether a larger head is also present.
3. A larger but unrelated tree must be rejected even if it has a greater tree size.
4. Reconciled checkpoint output can be consumed by CPIE-022 so archive inclusion is checked against the exact target head.

## Implementation

- src/gilts_continuity/cpie021.py: extracted single-attestation verifier so signature/scope checks are reusable.
- src/gilts_continuity/cpie023.py: multi-size witness reconciliation using CPIE-009's verify_consistency.
- src/gilts_continuity/cpie020.py: optional consistency-proof map selects CPIE-023; otherwise exact-same-head CPIE-021 behavior remains.
- tests/test_cpie023.py: valid extension, missing/invalid proof, non-extension, fork, same-head and duplicate cases.
- tests/test_cpie020.py: full-chain test now uses two witnesses at different tree sizes, a valid proof, genuine RFC 3161 token, archived CRL and CPIE-022 inclusion against the reconciled target.

## Threat analysis

CPIE-023 rejects:
- repeated witness IDs;
- insufficient fresh trusted witness signatures;
- same-size conflicting roots;
- missing proof for any smaller checkpoint;
- malformed or invalid consistency proof;
- a larger tree that does not preserve the smaller checkpoint's prefix.

Residual risks include publisher equivocation outside the supplied witness set, witness collusion, compromised trust registries, eclipse attacks, stale but internally consistent checkpoints, missing proof delivery and no global currentness guarantee.

## Limitations

The prototype is offline and receives proof paths from the caller. It does not implement witness discovery, proof transport, anti-eclipse protection, global consensus, independent infrastructure attestation or semantic event validation. A consistency proof only establishes prefix relation. It does not prove event truth or that the log is complete.

## Measured results

Full repository CI passed 266 tests in 11.045 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710631275). The full composite integration test exercised a genuine OpenSSL RFC 3161 token over the exact CPIE-020 commitment, a local TSA chain and CRL, two witness heads at different sizes, consistency proof reconciliation and CPIE-022 inclusion against the reconciled target.

All keys and evidence are synthetic. No production, field or real identity data was used.

## References

- RFC 9162, Certificate Transparency Version 2.0, Section 2.1.4: https://www.rfc-editor.org/rfc/rfc9162.html
- GILTS R019/CPIE-009, R031/CPIE-021 and R032/CPIE-022.
