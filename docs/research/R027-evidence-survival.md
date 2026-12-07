# R027 — Evidence Survival Beyond the Lifetime of Its Original Source

**Protocol:** CPIE-017  
**Status:** v0.1 synthetic research prototype. No real identity, DNA, telecom, location or device evidence.

## Abstract
R027 asks whether archived evidence can still be evaluated after its issuer disappears or its signing key is retired or compromised. Provider availability and historical key status are separate dimensions. A signature is not self-dating, and cryptographic integrity does not establish claim truth.

## Research question
Can GILTS preserve and evaluate historical trust context without requiring the original provider to remain operational?

## Definitions
- Source availability: whether the original organization can currently be contacted.
- Key status: authenticated lifecycle state at a particular time.
- Signing time: time supported by independent timestamp evidence, not merely a signer-supplied field.
- Historical validity: whether trust evidence supports the key being authorized and uncompromised at signing.
- Status-history completeness: a verifiable, gap-free, non-forked registry event chain.

## Related work
RFC 3161 describes trusted timestamp tokens as proof that data existed before a time and provides a method for checking certificate status at the timestamped time. It discusses renewing trust in timestamp evidence as keys age. TUF already provides signed, versioned metadata, threshold roles, expiry and rollback/freeze protections. RFC 9162 defines signed tree heads and Merkle consistency proofs and discusses comparing log views. W3C Verifiable Credentials Data Model v2.0 defines credentialStatus for information such as suspension or revocation, with details delegated to a status type.

CPIE-017 does not claim to invent timestamps, revocation, signed registries, transparency logs, archival evidence or rollback detection.

## Hypotheses
1. Provider disappearance can be reported independently from key validity.
2. Normal retirement need not invalidate signatures demonstrably made before retirement.
3. A compromise with a reliable effective time differs from a compromise with unknown timing.
4. Missing, stale, conflicting or tampered trust history must produce an indeterminate result.
5. Historical evaluation can survive source closure if evidence, trust history and independently anchored time evidence are archived.

## Model and prototype
CPIE-017 adds a registry-signed, hash-linked key-status event sequence. Each event binds protocol, registry, sequence, issuer/key, status, effective time, recorded time and predecessor event identifier. The prototype verifies the registry signature, event identifier, contiguous sequence and predecessor link before evaluating key status at a supplied signing time.

Statuses: active, retired, compromised, compromise_time_unknown.

## Synthetic experiments
Tests cover provider closure after signing; normal retirement; signing after retirement; compromise before signing; compromise after signing; unknown compromise time; tampered status event; missing sequence; untrusted registry key; absent trust history; and conflicting same-time statuses.

## Security and privacy
Registry signatures authenticate event origin and integrity, not the truth of a compromise report. The registry key is a trust anchor. A malicious or captured registry can publish false history. A chain is not independently time-anchored merely because events contain timestamps. The signing_time input must be backed by independently trusted timestamp evidence; this prototype does not implement RFC 3161 or validate timestamp tokens. Registry history should be independently witnessed and rollback protected before production.

Provider closure must not be conflated with key compromise. A compromised key with unknown compromise time cannot safely be treated as valid merely because the signature verifies.

## Limitations
Synthetic only. No RFC 3161 integration, timestamp parser, TUF metadata, W3C status list, registry transparency, witness quorum integration, archival storage, legal adjudication or production rollback protection. The prototype assumes trusted signing-time input and trusted registry public key. It verifies one linear event chain; it does not resolve multiple registry forks or prove registry independence. It does not establish source truth, human identity, DNA match, location accuracy or telecom attribution.

## Measured results
Ten synthetic test cases are defined. Full repository CI result will be recorded after the implementation workflow completes.

## Conclusion
The lifetime of a provider should not define the lifetime of every previously issued evidence item. What survives is a verifiable evidence package whose provenance and trust context can be re-evaluated. The weakest missing element is trustworthy chronology: without independent time anchoring and a trustworthy status timeline, “valid when signed” remains an assertion.

## Open questions
1. How should registry events be independently timestamped and witnessed?
2. How can registry forks be reconciled without assuming the larger version is correct?
3. How can a trust registry migrate when its own signing keys are compromised?
4. What is the minimum archive bundle for decades-long verification?
5. How should source correction, legal challenge and later fraud discovery affect historical evidence?

## References
- RFC 3161, Internet X.509 Public Key Infrastructure Time-Stamp Protocol: https://www.rfc-editor.org/rfc/rfc3161
- The Update Framework Specification: https://theupdateframework.github.io/specification/latest/
- RFC 9162, Certificate Transparency Version 2.0: https://www.rfc-editor.org/rfc/rfc9162
- W3C, Verifiable Credentials Data Model v2.0 (Recommendation, 15 May 2025): https://www.w3.org/TR/vc-data-model/

## Validation
To be updated from the GitHub Actions run for the CPIE-017 implementation commit.
