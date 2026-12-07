# R020 — Cryptographically Verified Checkpoint Advancement

**Status:** CPIE-010 research paper and synthetic reference implementation. Repository CI passed 116 tests in 17.563 seconds.

## Abstract

R020 integrates the RFC 9162-style Merkle consistency verifier from CPIE-009 with the witnessed checkpoint verifier from CPIE-008. Instead of accepting a caller-supplied boolean as evidence that a newer checkpoint extends a prior checkpoint, the integrated path validates the supplied consistency proof against the previously trusted tree size and root, then applies the existing witness-quorum and stale/fork checks.

## Research question

Can GILTS require a verifier to validate append-only history continuity cryptographically before accepting a witnessed checkpoint advance?

## Related work

RFC 9162 specifies Merkle Tree Hash construction and consistency proofs. CPIE-008 already verifies distinct configured witness attestations, detects authenticated conflicting heads, and compares checkpoints against a caller-supplied trusted floor. R020 composes these existing techniques; it does not claim to invent Merkle proofs, witness attestations, or transparency logs.

Primary reference: https://www.rfc-editor.org/rfc/rfc9162.html

## Model and assumptions

A checkpoint is represented by (tree_size, tree_root). The previous tuple is the verifier's trusted floor. The proposed tuple is accompanied by a consistency path and witness attestations. In this prototype, tree size is assumed to equal the number of canonical event leaves; canonical event serialization is not yet specified.

For an advancing checkpoint, acceptance requires:
1. A valid Merkle consistency proof from the previous size/root to the proposed size/root.
2. A valid configured-witness quorum over the proposed identity, size and root.
3. No stale checkpoint or same-size fork relative to the trusted floor.

An unchanged checkpoint requires no proof. A stale checkpoint is rejected. The first checkpoint remains a separate bootstrap/trust-anchor problem and is not solved by this advancement function.

## Implementation

- `src/gilts_continuity/anchoring.py`: adds `verify_witnessed_checkpoint_with_consistency`.
- The new function invokes CPIE-009's `verify_consistency` before invoking the CPIE-008 witness verifier.
- The legacy boolean-gated function remains for compatibility; new advancement integrations should use the proof-based function. The boolean is no longer accepted as external proof evidence by the new API.
- `tests/test_cpie010_checkpoint_consistency.py`: tests valid advancement, missing/tampered proof, wrong old/new roots, witness-quorum enforcement, unchanged checkpoint and stale checkpoint behavior.

## Security analysis

The consistency proof establishes a relationship between two Merkle commitments, not the truth or legitimacy of the underlying events. Witness signatures authenticate witness statements under configured keys; they do not prove witness independence or honesty. The previous trusted floor must be durably stored outside the publisher's rollback domain. A valid proof does not prevent isolated verifiers from receiving different histories; gossip and cross-view comparison remain necessary.

The current implementation does not yet define canonical event bytes, signed publisher tree-head envelopes, bootstrap trust, durable verifier state, witness discovery or gossip. It is a composition prototype, not a production transparency network.

## Acceptance criteria

- [x] Verify actual Merkle consistency before accepting an advancing checkpoint.
- [x] Preserve configured witness quorum enforcement.
- [x] Reject missing, malformed or tampered consistency paths.
- [x] Reject mismatched old and new roots.
- [x] Preserve stale and unchanged checkpoint behavior.
- [x] CI passes on the branch: 116 tests passed in 17.563 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47651570711).
- [ ] Independent cross-implementation tests against an RFC 9162 implementation.
- [ ] Specify canonical event serialization and authenticated tree-head envelopes.

## Conclusion

CPIE-010 closes a specific trust gap in CPIE-008: an advancing checkpoint can now be gated on a cryptographically verified Merkle extension path rather than an externally supplied boolean. It does not solve rollback-resistant local state, bootstrap trust, witness collusion or global split-view prevention.
