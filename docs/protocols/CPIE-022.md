# CPIE-022 — Archive Commitment Inclusion Proofs

**Status:** CPIE-022 inclusion verified in a genuine-timestamp CPIE-020 full-chain test; 259-test repository CI passed; independent review pending  
**Research paper:** R032  
**Protocol version:** 1 (prototype)

## 1. Purpose

CPIE-022 proves that the exact CPIE-020 core archive commitment is included as a leaf in a publisher-authenticated Merkle tree. It closes a specific limitation in CPIE-021: a witness signature can attest an association between a commitment and a checkpoint, but without an inclusion proof that association is only a witness assertion.

## 2. Archive leaf encoding

The leaf data is:

`GILTS-CPIE-022-ARCHIVE-COMMITMENT-LEAF-v1 || 0x00 || commitment_sha256_bytes`

The commitment must be exactly 32 bytes. The RFC 9162 leaf hash function then applies its own `0x00` leaf prefix. The protocol-specific prefix prevents the archive commitment from being confused with unrelated raw event bytes.

## 3. Proof object

The proof object carries:
- exact archive commitment SHA-256;
- zero-based leaf index;
- tree size;
- Merkle root digest;
- RFC 9162 inclusion path.

The verifier must compare the proof's commitment, tree size and root with the locally computed CPIE-020 commitment and the checkpoint authenticated by CPIE-021. A proof for a different root or commitment is rejected.

## 4. Implementation

- `src/gilts_continuity/cpie022.py`
- `ArchiveInclusionProof`
- `ArchiveInclusionDecision`
- `archive_commitment_leaf`
- `create_archive_inclusion_proof`
- `verify_archive_inclusion_proof`

The implementation reuses CPIE-009's RFC 9162 Merkle inclusion proof primitive. It does not introduce a new Merkle construction.

## 5. Security properties and limits

A valid inclusion proof establishes that the exact domain-separated archive commitment leaf is part of the tree represented by the supplied root. The root still must be authenticated by a trusted publisher and, where policy requires, a witness quorum. Inclusion does not prove append-only continuity between different tree heads; that requires a consistency proof. Inclusion also does not prove the underlying evidence is true, complete, lawful or correctly attributed.

The leaf is a commitment, not raw evidence. Nevertheless, repeated commitments and associated metadata may enable correlation. Low-entropy evidence may be vulnerable to guessing if the commitment is not salted or otherwise privacy-protected.

## 6. Tests

Synthetic tests cover valid inclusion, wrong commitment, wrong tree size, wrong root, tampered path, incorrect leaf at proof-generation time, malformed digest and unsupported proof representation. The full repository CI passed **258 tests in 13.305 seconds** (run https://github.com/Iamgetty/GILTS/actions/runs/47708106887).

## 7. References

- RFC 9162, *Certificate Transparency Version 2.0*, §2.1.3: https://www.rfc-editor.org/rfc/rfc9162.html
- GILTS CPIE-009: Merkle hashing and inclusion/consistency proof primitives.
- GILTS CPIE-020: Composite offline evidence validation.
- GILTS CPIE-021: Challenge-bound witness attestations.


## Full-chain validation

The CPIE-020 integration test generates a genuine OpenSSL RFC 3161 token over the exact precomputed archive commitment, validates the TSA chain and archived CRL, verifies the CPIE-021 witness quorum and then verifies this inclusion proof against the same publisher-authenticated checkpoint. Full repository CI passed 259 tests in 8.857 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710299449).
