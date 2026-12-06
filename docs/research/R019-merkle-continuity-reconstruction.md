# R019 — Merkle-Based Continuity Reconstruction

**Research ID:** R019  
**Protocol:** CPIE-009  
**Status:** Reference implementation and synthetic tests; not independently reviewed.

## Abstract

GILTS requires a way to verify that a newer continuity history preserves a previously trusted history without requiring every verifier to download and reprocess every event. This paper evaluates Merkle consistency proofs as a compact cryptographic link between old and new history commitments. A reference implementation follows the Merkle Tree Hash and consistency verification construction in RFC 9162. Synthetic tests cover every old/new tree-size pair through 64 leaves, malformed and tampered proofs, wrong roots, and proof-size behavior at 1,024 leaves.

## 1. Research question

Can a verifier establish append-only continuity between two authenticated history commitments using a compact proof?

## 2. Related work

RFC 9162, Certificate Transparency Version 2.0, specifies Merkle Tree Hash construction, inclusion proofs and consistency proofs. Section 2.1.4 describes a consistency proof as the nodes needed to establish that the first m inputs in a larger tree are identical to those committed by an earlier tree head. GILTS adopts this established construction; it does not claim to invent it.

Primary reference: https://www.rfc-editor.org/rfc/rfc9162.html

## 3. Proposed model

An event sequence is transformed into leaf hashes using domain separation:

L(d) = SHA-256(0x00 || d)

Internal nodes use:

N(a,b) = SHA-256(0x01 || a || b)

The Merkle Tree Hash uses the RFC's recursive split at the largest power of two smaller than the current subtree size. A consistency path connects an earlier tree head (m, root_m) to a later head (n, root_n), with 0 < m < n.

## 4. Method

The implementation uses Python hashlib SHA-256 and follows RFC 9162 Section 2.1.4.2 for consistency verification. Proof generation recursively constructs the minimal path. Tests are deterministic and use synthetic event bytes only.

## 5. Results

The synthetic test suite checks:
- every old/new size pair for new tree sizes 2 through 64;
- tampered proof rejection;
- incorrect old-root and new-root rejection;
- invalid tree-size rejection;
- malformed hexadecimal and hash-length rejection;
- a 1,024-leaf case with a proof path no longer than 11 nodes.

These are software unit tests, not a cryptographic security proof or independent interoperability certification.

## 6. Security analysis

A valid consistency proof shows a relationship between two Merkle commitments. It does not establish event truth, issuer honesty, freshness, witness independence, or availability of the underlying event data. Tree heads must be authenticated and checked against a verifier-held trusted floor. Split views require independent witness observations and gossip.

Canonical event encoding and schema versioning are essential: Merkle trees commit to bytes, not to an abstract semantic event. If different implementations serialize the same event differently, they may produce different commitments.

## 7. Limitations and open work

- No integration with signed CPIE-008 checkpoints yet.
- No network gossip or distributed witness implementation.
- No production event schema or canonicalization profile.
- No proof of event data availability or reconstruction.
- No independent cross-implementation conformance test.
- No performance benchmark beyond the bounded proof-size experiment.

## 8. Conclusion

The implementation establishes a reusable Merkle consistency primitive for GILTS. It makes continuity between two history roots independently checkable with a compact proof, while preserving the distinction between commitment consistency and truth of the underlying identity evidence.
