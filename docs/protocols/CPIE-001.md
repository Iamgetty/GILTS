# CPIE-001 — Continuity Proof Protocol

**Version:** 0.1-draft  
**Status:** Research protocol proposal; not standardized or production-ready  
**Applies to:** Synthetic GILTS continuity prototype

## 1. Purpose

CPIE-001 defines a minimal way to represent an ordered series of authorized identity-state transitions while allowing externally visible identifiers to rotate. It does not claim that a chain alone proves a real-world human identity. It proves that records were signed by the key corresponding to a configured trust anchor and that the record sequence is internally consistent.

## 2. Security objectives

- Detect modification of a signed transition.
- Detect missing, reordered or relinked transitions.
- Permit pseudonym rotation without placing a stable public identifier in every event.
- Support independent verification using an enrolled public key.
- Fail closed when the chain is invalid or the trust anchor is unavailable.

## 3. Explicit trust assumptions

1. An enrollment authority securely binds an initial public key to an identity after an approved process.
2. The verifier obtains that public key through a trusted channel or validates a higher-level credential.
3. The private key remains under the authorized holder's control.
4. Cryptographic algorithms and implementations are correctly deployed.
5. The verifier enforces revocation, expiry, purpose and authorization policies outside this minimal chain format.

A self-supplied public key does not prove who owns the key. Without an independently trusted enrollment binding, the protocol proves only internal cryptographic consistency.

## 4. Transition record

The canonical signed body contains:
- protocol version;
- monotonically increasing sequence number;
- previous record digest (or GENESIS);
- event type;
- context-specific public identifier;
- minimal JSON payload;
- signing public key identifier/material.

The prototype serializes JSON deterministically (sorted keys, compact separators, UTF-8, non-finite numbers rejected), computes SHA-256 over the canonical body, and signs the digest using Ed25519.

## 5. Append procedure

1. Validate event type and JSON payload.
2. Determine the next sequence number.
3. Link to the preceding record digest.
4. Generate a fresh context-specific pseudonym.
5. Canonicalize the record body.
6. Compute SHA-256 digest.
7. Sign digest using the enrolled Ed25519 private key.
8. Append the record.

## 6. Verification procedure

1. Obtain the expected enrolled public key from trusted enrollment state.
2. Require each record's public key to match that expected key.
3. Check sequence continuity beginning at zero.
4. Check previous-digest continuity beginning at GENESIS.
5. Recompute each canonical digest.
6. Verify each Ed25519 signature.
7. Return the first failure and number of successfully checked records.
8. Return valid only if every record passes.

A verifier MUST NOT treat a public key embedded in an untrusted record as its own trust anchor. The trusted key must be supplied independently.

## 7. Threat handling

| Threat | Protocol response |
|---|---|
| Payload tampering | Digest/signature failure |
| Reordering | Sequence check failure |
| Deletion from middle | Previous-digest or sequence failure |
| Record substitution | Digest/signature failure |
| Foreign signing key | Trusted-key mismatch |
| Replay of an old valid prefix | Requires external latest-checkpoint/version policy; chain alone cannot detect stale but valid history |
| Forked histories | Requires checkpoint comparison or a trusted coordinator/gossip mechanism |
| Key compromise | Requires revocation and recovery protocol; not solved in v0.1 |

## 8. Privacy properties and limitations

Pseudonym rotation reduces direct reuse of one public label but does not prevent correlation through timing, payloads, network metadata, repeated public keys or shared event details. The prototype does not implement zero-knowledge proofs, pairwise verifier keys or unlinkability guarantees.

## 9. Recovery and revocation

Out of scope for this version. Future versions must define key rotation authorization, lost-key recovery, revocation distribution, checkpoint freshness, competing transitions and dispute resolution. Recovery must not silently rewrite history.

## 10. Conformance tests

A CPIE-001 implementation must test:
- valid chain;
- modified payload;
- modified signature;
- changed public key;
- broken previous link;
- reordered sequence;
- invalid JSON payload;
- empty chain;
- long chain and performance;
- stale checkpoint and fork detection (future extension).

## 11. Non-claims

CPIE-001 does not identify a person from DNA, voice, phone calls, location or touch. It does not provide telecom access, location acquisition, biometric verification, legal authorization or production-grade key custody. It is a cryptographic continuity primitive requiring a trusted enrollment and policy layer.
