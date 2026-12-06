# R025 — Semantic Conflict Classification Without Automatic Winners

**Protocol:** CPIE-015  
**Status:** Synthetic research implementation; validation pending CI. No production or real-identity use.

## Abstract

CPIE-014 reconstructs authenticated event histories across partitions but deliberately does not decide which conflicting claim is correct. R025 investigates whether a verifier can classify claim-level relationships while preserving all source evidence. CPIE-015 introduces signed claim assertions, explicit supersession references and a policy map of authorities permitted to correct particular claim types. It distinguishes agreement, authorized correction, unresolved conflict and same-issuer divergent assertions. It does not infer truth from recency, majority, sequence or signature count.

## Research question

Can a system classify semantic relationships between competing identity claims without silently discarding evidence or inventing a winner?

## Definitions

- **Assertion:** signed statement about one subject and one claim type, represented here by a digest of its value.
- **Claim slot:** the pair (subject reference, claim type) used to group assertions.
- **Correction:** a new assertion that explicitly references the exact prior assertion ID and is signed by an issuer enrolled for that claim type.
- **Unresolved conflict:** multiple authenticated values without a valid correction relationship.
- **Suspected fork:** one issuer has authenticated competing values for the same claim slot without a valid correction. This is a review signal, not proof of malice.
- **Duplicate assertion:** multiple authenticated assertions with the same value digest.

## Hypotheses

1. Explicit, policy-authorized supersession can distinguish a correction from an ordinary competing update.
2. Invalid, foreign or unauthorized assertions can be excluded without deleting authenticated evidence.
3. Conflicting claims can remain represented as a graph of provenance rather than a single mutable field.
4. Signatures establish key control and transcript integrity, not the truth of the asserted value.

## Model

Each assertion signs a domain-separated transcript binding protocol version, identity reference, subject reference, claim type, value digest, issuer, key ID, optional superseded assertion ID and correction reason. The assertion ID commits to the transcript and signature.

The correction policy is configured out-of-band as a mapping from claim type to permitted issuer IDs. A correction is accepted only if the signature verifies under an enrolled issuer key, identity matches, the referenced assertion is present and authenticated, subject and claim type match, issuer is authorized, and a non-empty reason is signed into the assertion.

Every authenticated assertion remains in the output, including superseded evidence. Policy configuration itself is a trust input and requires governance/versioning before production use.

## Classification

- authorized_correction: a valid authorized supersession leaves one active value.
- single_supported_value: authenticated evidence contains one value.
- duplicate_assertion: multiple assertions agree on the same value digest.
- unresolved_conflict: multiple values remain and no valid correction resolves them.
- suspected_fork: one issuer has signed competing values without a valid correction.

These are evidence classifications, not adjudications of real-world truth. suspected_fork is deliberately not named malicious_fork.

## Method and synthetic experiments

The implementation uses Ed25519 signatures and SHA-256 value commitments. Tests exercise authorized correction, unauthorized correction, missing correction authority, competing issuers, same-issuer divergence, invalid signatures, foreign identity scope, duplicate values and repeated delivery.

No raw claim value is stored by this primitive. The caller supplies a digest. Low-entropy values can still be guessed by an observer; production systems need keyed commitments or salted commitments with careful disclosure controls.

## Security and privacy analysis

- Signatures bind issuer and correction metadata, preventing an intermediary from rewriting a correction reason or target.
- Exact supersession prevents a correction from vaguely referring to an entire subject history.
- Authority policy is a critical trust boundary; compromise or misconfiguration can authorize false corrections.
- Issuer key rotation, policy versioning, revocation, timestamps, nonce/replay semantics and durable policy history are not yet integrated.
- A digest is not encryption and may leak low-entropy values through dictionary attacks.
- A valid issuer can still make a false assertion.
- The prototype does not verify DNA, location, telecom events or human identity.

## Limitations

This is a deterministic synthetic classifier, not a complete semantic reasoning engine. It does not understand natural-language claims, evaluate source quality, determine whether evidence is factually true, or resolve legal disputes. Corrections are only recognized when the referenced assertion is present in the current evidence set. Multi-step correction chains, policy evolution and correction cycles need additional formal treatment. A policy-authorized correction is not proof that the corrected value is true.

## Conclusion

CPIE-015 adds a conservative claim-level layer to the CPIE research line: explicit authority and provenance can classify some corrections without automatic winner selection. Ambiguous claims remain unresolved and all authenticated source assertions are retained. The next step is to formalize policy versioning, correction-chain semantics and evidence-specific disclosure.

## Open questions

1. How should policy changes be versioned and independently witnessed?
2. Can correction chains be validated incrementally across disconnected domains?
3. How can verifiers disclose enough provenance to audit a correction without exposing unrelated claims?
4. How should a correction cycle or mutually superseding assertions be represented?
5. How can biological-lab attestations be represented as typed assertions without sharing genetic data?

## Related work

- RFC 9162, Certificate Transparency Version 2.0, for authenticated append-only log consistency; it does not define semantic claim correction.
- W3C Verifiable Credentials Data Model v2.0, for issuer/holder/verifier credential semantics; this prototype does not replace that model.
- NIST SP 800-63-4 (2025), Digital Identity Guidelines, for identity proofing, authentication and federation considerations.

## Validation result

The full repository CI passed **171 tests in 9.834 seconds** after an initial run exposed duplicate handling for replayed assertion delivery. The implementation was corrected to deduplicate identical assertion IDs while retaining separate assertions from distinct issuers. Run: https://github.com/Iamgetty/GILTS/actions/runs/47694444587

This result is synthetic software validation only; it is not field validation or an independent security audit.

This note is an engineering research draft. A full primary-source review, policy threat analysis and formal verification remain outstanding.
