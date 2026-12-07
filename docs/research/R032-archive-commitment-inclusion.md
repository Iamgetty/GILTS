# R032 — Verifiable Inclusion of Portable Evidence Commitments in Transparency Trees

**Research identifier:** R032  
**Protocol workstream:** CPIE-022  
**Status:** Full CPIE-020 integration tested with genuine RFC 3161 token, archived CRL and CPIE-021 quorum; 259-test repository CI passed  
**Scope:** Synthetic Merkle inclusion proofs for domain-separated archive commitments

## Abstract

CPIE-021 binds witness signatures to an archive commitment and a publisher-authenticated checkpoint, but a witness signature alone does not prove that the commitment is a leaf in the checkpoint's Merkle tree. R032 studies a minimal, interoperable way to prove this membership. CPIE-022 defines a domain-separated archive leaf encoding and reuses the inclusion-proof algorithm specified by RFC 9162. The verifier binds the inclusion proof to the exact locally computed CPIE-020 commitment and the same checkpoint authenticated by CPIE-021.

## Research question

Can a portable evidence archive commitment be proven to be a member of an independently authenticated Merkle transparency tree without revealing the underlying evidence bytes?

## Related work

RFC 9162 §2.1.3 defines Merkle inclusion proofs: a proof path supplies the missing sibling nodes needed to reconstruct the tree root from a particular leaf. The same RFC separately defines consistency proofs in §2.1.4. These are different properties: inclusion proves membership in one tree; consistency proves that a later tree extends an earlier one. CPIE-022 reuses the RFC construction and does not claim to invent it.

## Model

CPIE-020 computes a stable domain-separated commitment over the signed core archive. CPIE-022 maps that 32-byte digest into a protocol-specific leaf:
`GILTS-CPIE-022-ARCHIVE-COMMITMENT-LEAF-v1 || 0x00 || digest`.

The publisher commits this leaf to a Merkle tree. A proof package contains the digest, leaf index, tree size, root and inclusion path. The verifier independently recomputes the CPIE-020 commitment, compares it with the proof, verifies the path, and checks that the tree size/root equal the checkpoint authenticated by CPIE-021.

## Hypotheses

1. A domain-separated leaf encoding prevents archive commitments from being confused with other event types.
2. RFC 9162 inclusion proofs can prove archive-commitment membership with logarithmically sized paths.
3. Binding proof metadata to the witness-authenticated checkpoint prevents proof substitution across different roots.
4. The proof can be verified without access to raw evidence if the verifier has the signed archive and trust material required by CPIE-020.

## Implementation

- `src/gilts_continuity/cpie022.py`: archive leaf encoding, proof object, generation helper and verifier.
- `src/gilts_continuity/merkle.py`: generic RFC 9162 inclusion proof generation and verification.
- `tests/test_cpie022.py`: archive-specific negative and positive tests.
- `tests/test_cpie009_merkle.py`: exhaustive generic inclusion tests across all leaf positions for tree sizes through 64 and a 1,024-leaf proof-size bound.
- CPIE-020 integration: required witness policy also requires archive inclusion proof and matches it to the same checkpoint.

## Threat analysis

The verifier must reject:
- a proof for another archive commitment;
- a proof with another tree size or root;
- an invalid or tampered sibling path;
- an incorrect leaf index;
- an unauthenticated tree head;
- a proof supplied without an accepted witness checkpoint when policy requires witness binding.

Residual risks include publisher equivocation, compromised publisher/witness keys, tree availability, trust-registry compromise, privacy correlation and evidence truth. A Merkle inclusion proof only proves membership of exact bytes under the specified encoding. It does not prove that the evidence is correct or that the issuer observed the event.

## Limitations

The prototype uses synthetic data and keys. It does not implement a production transparency log, network transport, inclusion-proof retrieval, peer discovery, anti-eclipse controls or durable rollback-resistant state. CPIE-022 does not replace consistency proofs. A proof is only as trustworthy as the publisher key and the authenticated checkpoint to which it is bound.

## Experiment design

- Exhaustive generic inclusion checks for all leaf positions in trees through 64 leaves.
- 1,024-leaf logarithmic proof-size test.
- Archive-specific proof tests for valid membership, wrong commitment, wrong root, wrong size, tampering and malformed proof objects.
- Composite tests to verify that required witness policy refuses a quorum without archive inclusion.

## Measured results

Full repository CI passed **258 tests in 13.305 seconds** after CPIE-022 integration and the corrected composite-report assertion: https://github.com/Iamgetty/GILTS/actions/runs/47708106887. All data and keys are synthetic.

## References

- RFC 9162, *Certificate Transparency Version 2.0*, §2.1.3 and §2.1.4: https://www.rfc-editor.org/rfc/rfc9162.html
- GILTS R019/CPIE-009, R030/CPIE-020 and R031/CPIE-021.


## Full-chain measured result

The full-chain CPIE-020 test validates the exact archive commitment using a genuine OpenSSL RFC 3161 token and then proves that the same commitment is included in the publisher-signed tree head authenticated by CPIE-021. The verifier uses the same tree size and root for witness and inclusion checks. Full repository CI passed 259 tests in 8.857 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710299449).
