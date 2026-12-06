# CPIE-009 — Merkle-Based Continuity Reconstruction

**Status:** Research protocol and reference implementation. The Merkle consistency and inclusion primitives are implemented and tested against synthetic data. It is not yet integrated into signed GILTS checkpoints or witness gossip.

## 1. Research question

Can a verifier prove that a newer identity-history commitment extends an earlier commitment without retrieving and re-hashing the entire history?

## 2. Standards basis

CPIE-009 adopts the Merkle Tree Hash, inclusion proof and consistency proof constructions described in RFC 9162, Sections 2.1.1, 2.1.3 and 2.1.4. It does not claim to invent Merkle trees or append-only consistency proofs.

RFC 9162 defines domain-separated leaf and internal-node hashing, an inclusion proof that establishes a particular leaf is committed by a tree head, and a consistency proof that establishes that the first m leaves of a larger tree are the same as the leaves committed by the earlier tree head. Both proof paths are logarithmically bounded in tree size.

Primary source: https://www.rfc-editor.org/rfc/rfc9162.html

## 3. Tree definition

For raw event bytes d:

- Leaf: L(d) = SHA-256(0x00 || d)
- Internal node: N(left,right) = SHA-256(0x01 || left || right)
- Empty tree: SHA-256(empty byte string)
- Non-empty tree hash follows the RFC 9162 recursive split at the largest power of two strictly smaller than the number of leaves.

The prefix bytes separate leaf hashing from internal-node hashing.

## 4. Continuity proof

Given old tree head (m, root_m), new tree head (n, root_n), and a consistency path P, where 0 < m < n, the verifier applies the RFC 9162 Section 2.1.4.2 algorithm. Acceptance means the supplied path reconstructs both roots under the specified tree shape. It proves append-only consistency of the committed leaf sequence, assuming collision resistance of SHA-256 and correct tree-head authentication.

It does not prove that events are true, that an issuer is honest, or that an event should have been included. It proves a relationship between two cryptographic commitments.

## 5. Implementation

- src/gilts_continuity/merkle.py: leaf hashing, Merkle Tree Hash, consistency path generation and verification.
- tests/test_cpie009_merkle.py: exhaustive old/new consistency size-pair checks and every leaf position for tree sizes through 64; malformed proof/hash and tamper rejection; 1,024-leaf logarithmic proof-size checks for both proof types.
- Uses Python's hashlib SHA-256; no new third-party cryptographic dependency.

## 6. Inclusion proof

For a leaf d at zero-based index i in a tree of size n, an inclusion path P is generated and verified using RFC 9162 Section 2.1.3. Acceptance means the leaf hash and path reconstruct the authenticated tree root. This proves membership of the exact byte string under the chosen tree encoding; it does not prove the truth or legitimacy of the committed data.

The implementation exposes `inclusion_proof(leaf_index, leaves)` and `verify_inclusion(leaf, leaf_index, tree_size, proof, expected_root)`. The archive-specific leaf encoding and CPIE-021 integration are separate protocol work and must define domain separation before using this generic primitive.

## 7. Security and trust boundaries

- Both tree heads must be authenticated independently (for example, signed publisher checkpoints plus CPIE-008 witness attestations).
- A valid proof does not establish freshness; compare the new head with a verifier-held trusted floor and witness observations.
- A valid proof does not prevent two different histories from being shown to isolated verifiers. Witness gossip and cross-view comparison remain necessary.
- The event encoding must be canonical and versioned before production use. Ambiguous encodings can create semantic disagreement even when byte-level proofs are valid.
- A Merkle proof cannot recover missing event contents; it verifies commitments. Availability and reconstruction require separately retained event data or sufficient evidence fragments.
- SHA-256 is used to match RFC 9162's tree construction; this is not a claim that GILTS created a new hash function.

## 8. Experiments and acceptance criteria

- [x] Generate and verify consistency paths across every old/new size pair for tree sizes 2 through 64.
- [x] Generate and verify inclusion paths for every leaf position in tree sizes 1 through 64.
- [x] Reject tampered proof nodes.
- [x] Reject incorrect old and new roots.
- [x] Reject invalid size relationships and malformed hexadecimal inputs.
- [x] Check consistency and inclusion proof path logarithmic bounds at 1,024 leaves.
- [ ] Integrate consistency verification into CPIE-008 checkpoint advancement, replacing the caller-provided boolean.
- [ ] Add authenticated tree-head envelope and canonical event encoding.
- [ ] Add witness gossip, cross-verifier comparison and partition simulations.
- [ ] Benchmark proof generation and verification at 10^3, 10^5 and 10^6 events.
- [ ] Independent review and cross-test against a separately maintained RFC 9162 implementation.

## 9. Conclusion

CPIE-009 provides standards-based Merkle inclusion and consistency primitives for GILTS. It is a meaningful advance from trusting a caller's assertion that a chain was checked: a verifier can validate a compact proof linking two tree heads. Integration into signed identity checkpoints and distributed witness observations is the next milestone.
