# CPIE-015 — Claim-Level Semantic Conflict Classification

**Status:** v0.1 synthetic prototype; full repository CI passed 171 tests in 9.834 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47694444587).

## Purpose

CPIE-015 adds a conservative claim-level classifier above CPIE-014's authenticated causal event graph. It classifies evidence relationships without deleting source assertions or selecting winners based on timestamps, majority, sequence or event ordering.

## Signed assertion

The domain-separated assertion transcript binds protocol version, identity reference, subject reference, claim type, SHA-256 value digest, issuer ID, key ID, optional exact superseded assertion ID and optional correction reason. The assertion ID is derived from the signed transcript. Raw claim values are outside this primitive.

## Correction rule

A correction is recognized only when the assertion verifies under an enrolled issuer key, matches the expected identity, references an exact authenticated assertion, matches its subject and claim type, is signed by an issuer explicitly authorized for that claim type, and includes a non-empty signed reason.

All source assertions remain in the result. A correction changes classification, not historical evidence.

## Outcomes

- authorized_correction
- single_supported_value
- duplicate_assertion
- unresolved_conflict
- suspected_fork — same issuer has signed competing values; this is a review signal, not proof of malicious behavior.

Invalid or foreign evidence is reported as rejected. No outcome establishes real-world truth.

## Trust assumptions and limitations

Correction-authority policy and issuer keys are configured out-of-band. Policy versioning, revocation, durable replay protection, correction cycles, natural-language semantics and multi-step correction chains are not yet implemented. SHA-256 digests of low-entropy values may be guessable. Signatures prove key control, not claim truth. The prototype uses synthetic data only.
