# CPIE-021 — Challenge-Bound Witness Attestations for Composite Archives

**Status:** CPIE-020 integration exercised in a genuine-timestamp full-chain test with CPIE-022 inclusion; 259-test repository CI passed; independent review pending  
**Research paper:** R031  
**Protocol version:** 1 (prototype)

## 1. Purpose

CPIE-021 adds an independently signed witness statement to CPIE-020. Each statement binds the exact CPIE-020 core archive commitment to a purpose-scoped identity reference, a verifier challenge, and a publisher-authenticated Merkle tree head.

The protocol reuses Ed25519 and CPIE-011 tree-head envelopes. It does not claim to invent digital signatures, threshold/quorum systems, Merkle trees, or transparency logs.

## 2. Witness statement

The signed, domain-separated transcript binds:
- protocol identifier and version;
- identity reference and purpose context;
- SHA-256 CPIE-020 core archive commitment;
- fresh verifier challenge;
- issue and expiry times;
- witness identifier;
- complete publisher-signed tree-head tuple: identity, tree size, root, timestamp, publisher key ID and publisher signature.

The witness signature attests that the witness associates this exact archive commitment and scope with the stated checkpoint. The verifier separately validates the publisher signature using an explicit publisher-key registry.

## 3. Verification policy

A verifier supplies:
- expected identity reference, purpose context, archive commitment and challenge;
- current verification time;
- trusted witness public keys;
- trusted publisher public keys;
- required distinct-witness quorum.

Each witness must be trusted, unique, correctly signed, in scope, challenge-matched and within its validity interval. The publisher tree head must independently verify.

## 4. Conservative outcomes

- `witness_quorum_verified`: at least the configured number of distinct witnesses attest the same archive commitment, purpose, challenge and exact checkpoint.
- `insufficient_fresh_witness_quorum`: too few valid distinct witnesses.
- `duplicate_witness_id`: a witness identity is repeated; duplicates never increase quorum.
- `authenticated_checkpoint_fork`: same-size publisher-authenticated roots conflict.
- `checkpoint_disagreement_requires_consistency`: witnesses report different checkpoint tuples; this version does not infer extension or choose a winner.

## 5. Security and privacy requirements

- Witnesses must sign a fresh, verifier-generated unpredictable challenge.
- Archive commitment, identity scope, purpose scope and checkpoint are signed together.
- Trust registries are explicit; unknown witness or publisher keys are rejected.
- Expired and future-issued attestations are rejected.
- Duplicate witness IDs cannot count twice.
- Same-size conflicting roots remain visible; no majority winner is selected.
- Do not place raw DNA, voice, location or device data in the witness transcript. The archive commitment is a digest, but low-entropy inputs and metadata may still permit correlation or guessing.
- A witness ID does not prove independent ownership, infrastructure or governance.

## 6. Critical limitation: attestation is not inclusion

CPIE-021 v1 does **not** include a Merkle inclusion proof showing that the archive commitment is a leaf in the publisher's tree. It binds the archive commitment to the checkpoint by the witness's signature. The witness is therefore making an assertion about that association. A future profile must add a formally specified leaf encoding and RFC 9162 inclusion-proof verifier before GILTS can claim cryptographic inclusion in the transparency tree.

The current v1 also does not verify Merkle consistency between different checkpoint sizes. It refuses to order differing heads. It does not provide global consensus, peer discovery, anti-eclipse protection, rollback-resistant witness storage, or proof that the underlying evidence is true.

## 7. API

- `ArchiveWitnessAttestation`
- `WitnessBundleDecision`
- `create_archive_witness_attestation(...)`
- `verify_archive_witness_bundle(...)`

Implementation: `src/gilts_continuity/cpie021.py`  
Tests: `tests/test_cpie021.py`

## 8. Acceptance tests

Synthetic tests cover:
- two-of-three matching witnesses;
- duplicate witness IDs;
- wrong archive commitment;
- wrong purpose scope;
- stale challenge;
- expired and future-issued statements;
- same-size conflicting roots;
- differing checkpoint sizes;
- invalid witness signature;
- unknown publisher key.

The initial integrated repository CI passed 244 tests in 10.369 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47707711763). Passing these tests establishes implementation behavior only. It does not establish deployment security, real witness independence, or operational correctness.

## 9. Related work

RFC 9162 specifies Merkle inclusion and consistency proofs for Certificate Transparency. Its security discussion describes split-view behavior and states that gossip is an active research area rather than a protocol fully defined by RFC 9162. CPIE-021 must not be presented as a replacement for CT inclusion or consistency proofs.

The Update Framework (TUF) specifies threshold-signed metadata and explicit rollback/freeze protections. CPIE-021's quorum is a different witness-attestation use case and inherits the same need for explicit trust governance and monotonic state.

## 10. References

- RFC 9162, *Certificate Transparency Version 2.0*, especially §§2.1.3, 2.1.4, 8.3 and 11.3: https://www.rfc-editor.org/rfc/rfc9162.html
- The Update Framework Specification, threshold signatures and rollback/freeze checks: https://theupdateframework.github.io/specification/latest/
- GILTS CPIE-011: Authenticated Tree-Head Envelopes.
- GILTS CPIE-012: Independent Witness Floors.
- GILTS CPIE-013: Cross-Domain Witness Gossip.
- GILTS CPIE-020: Composite Offline Evidence Validation.


## Full-chain validation

CPIE-021 was exercised in the CPIE-020 full-chain test with two synthetic witness keys, a publisher-signed tree head, a genuine OpenSSL-generated RFC 3161 token over the exact archive commitment and a CPIE-022 inclusion proof against that same checkpoint. The full repository CI passed 259 tests in 8.857 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710299449). This is synthetic protocol integration evidence, not proof that witness operators are independent.
