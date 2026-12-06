# CPIE-011 — Authenticated Merkle Tree-Head Envelope

**Status:** Protocol v0.1; synthetic Ed25519 implementation composed with CPIE-010; 133-test repository CI passed.

## Purpose

Authenticate the exact checkpoint tuple before it is passed to CPIE-010. The publisher signature binds identity reference, tree size, Merkle root, timestamp, publisher key identifier, protocol version and a domain-separation label.

## Signature transcript

The current prototype encodes:
1. Fixed domain label `GILTS-CPIE-011-TREE-HEAD\0`.
2. One-byte protocol version.
3. Two-byte big-endian identity-reference byte length, followed by UTF-8 bytes.
4. Eight-byte big-endian tree size.
5. Exactly 32 root-digest bytes.
6. Eight-byte big-endian timestamp.
7. Two-byte big-endian key-ID byte length, followed by UTF-8 bytes.

Ed25519 signs the exact resulting byte sequence. Lengths and integer widths are fixed; no JSON parser or serializer participates in this signature transcript.

## Verification

The verifier:
- Requires the expected identity reference.
- Resolves the key ID only from configured trusted publisher keys.
- Reconstructs the transcript from the received fields.
- Verifies the Ed25519 signature.
- Rejects malformed fields, unknown key IDs and signature mismatches.

## API

- `create_signed_tree_head(...)`
- `verify_signed_tree_head(head, trusted_publishers, expected_identity_ref=...)`

## Relationship to standards

RFC 8785 JCS and RFC 8949 deterministic CBOR are established approaches to deterministic structured-data serialization. CPIE-011's fixed transcript is intentionally narrower and does not claim to replace either standard. A future interoperable event format should select and profile an existing standard.

## Integrated verifier operation\n\n`verify_authenticated_witnessed_checkpoint(...)` composes publisher-signature verification, CPIE-010 Merkle consistency verification and the configured witness quorum. Synthetic tests confirm that all three layers are required.\n\n## Limitations

A valid signature proves that the configured publisher key signed this tuple. It does not prove publisher honesty, event truth, freshness, append-only continuity or human identity. CPIE-010 consistency verification and a durable verifier-held trusted floor remain necessary. Publisher-key lifecycle and cross-language test vectors are not yet complete.
