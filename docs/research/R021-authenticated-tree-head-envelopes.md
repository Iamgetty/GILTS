# R021 — Authenticated Tree-Head Envelopes and Deterministic Signature Transcripts

**Status:** CPIE-011 research note and synthetic Ed25519 implementation composed with CPIE-010; 133-test repository CI passed in 11.475 seconds.

## Abstract

CPIE-010 verifies a Merkle consistency path and witness quorum, but its tree-head fields are passed as ordinary arguments. R021 adds a publisher-authenticated tree-head envelope that binds identity scope, tree size, Merkle root, timestamp and publisher key identifier in a fixed binary transcript before CPIE-010 accepts the checkpoint.

## Research question

How can GILTS authenticate the exact checkpoint tuple that is being verified, without depending on ambiguous or unspecified serialization?

## Related work

RFC 8785 defines JSON Canonicalization Scheme (JCS), producing invariant JSON suitable for hashing and signing by constraining input to I-JSON and sorting object properties deterministically. It is informational, not an Internet Standards Track specification. RFC 8949 defines deterministic CBOR encoding requirements, including preferred serialization and deterministic map-key ordering. GILTS should reuse these standards when it adopts JSON or CBOR payload formats rather than inventing a competing canonicalizer.

Primary references:
- RFC 8785: https://www.rfc-editor.org/rfc/rfc8785.html
- RFC 8949: https://www.rfc-editor.org/rfc/rfc8949.html

## Proposed model

CPIE-011 currently uses a small fixed binary transcript with:
- Domain-separation label and protocol version.
- Length-prefixed UTF-8 identity reference.
- Unsigned 64-bit tree size.
- Exactly 32 bytes of Merkle root.
- Unsigned 64-bit timestamp.
- Length-prefixed UTF-8 publisher key identifier.

An Ed25519 signature covers the entire transcript. The verifier resolves the key identifier through a configured trusted-publisher map and checks the expected identity scope.

## Implementation

- `src/gilts_continuity/tree_head.py`: immutable signed tree-head record, fixed transcript encoder, Ed25519 signing and verification.
- `tests/test_cpie011_tree_head.py`: positive signature verification and negative tests for wrong identity, unknown publisher, altered size/root/timestamp/key ID, malformed signature and invalid input.
- The envelope is designed to be consumed by CPIE-010; the full composition function is the next implementation task.

## Security and limitations

The signature authenticates the publisher's statement, not the truth of the events or the publisher's authority. Trust-anchor enrollment and key rotation/revocation remain governance concerns. A signed timestamp does not establish freshness or prevent replay; the verifier's durable trusted floor and consistency proof remain necessary. The current API does not enforce timestamp age because wall-clock freshness policy is deployment-specific and cannot replace rollback-resistant state.

The binary transcript is a deliberately narrow prototype, not a general serialization format. It needs cross-language test vectors and independent implementation review before interoperability claims. It does not replace RFC 8785 or RFC 8949.

## Open work

- [x] Compose signed tree-head verification directly with CPIE-010; publisher signature, Merkle proof and witness quorum all required.
- [ ] Publish cross-language transcript test vectors.
- [ ] Define publisher key enrollment, rotation and revocation.
- [ ] Define timestamp policy without treating timestamps as rollback protection.
- [ ] Evaluate RFC 8785 JCS versus RFC 8949 deterministic CBOR for future event serialization.
- [ ] Independent cryptographic review.
