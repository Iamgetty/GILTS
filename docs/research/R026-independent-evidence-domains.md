# R026 — Independent Evidence Domains and Privacy-Minimizing Identity Linkage

**Protocol:** CPIE-016  
**Status:** Synthetic prototype; CI validation pending. No real-person, DNA, location or telecom data.

## Abstract

R026 investigates whether evidence from separately administered domains can be verified under an explicit, limited linkage reference without centralizing underlying observations. CPIE-016 defines signed evidence attestations containing a commitment to an observation, evidence category, source-domain and issuer identifiers, scoped linkage reference, purpose context and validity interval. A verifier checks authenticity, issuer scope, freshness and category coverage. It reports source-domain diversity separately from category coverage and does not infer that observations are true or that human identity has been established.

## Related work

W3C Verifiable Credentials Data Model v2.0 and Data Integrity 1.0 already define machine-verifiable credential and integrity mechanisms. W3C Data Integrity 1.1 is a working draft dated 5 December 2026; its selective-disclosure discussion is non-normative. CPIE-016 does not invent credentials, signatures or selective disclosure. NIST SP 800-63-4 (2025), especially SP 800-63A-4 and SP 800-63C-4, addresses identity proofing, enrollment, federation and assertions.

## Model

The signed transcript binds protocol version, purpose-scoped linkage reference, evidence type, source domain, issuer/key identifiers, SHA-256 commitment, issue/expiry times, purpose context and nonce. A trust registry binds each issuer key to one source domain and permitted evidence types. The verifier rejects mismatched scope, purpose, issuer scope, unknown issuer, invalid signatures, future-issued and expired attestations. Duplicate delivery of an identical evidence ID is counted once.

The linkage reference is an explicit input from an authorized linkage process. CPIE-016 does not infer that a laboratory subject, telecom subscriber and device user are the same person from their attributes.

## Hypotheses

1. Evidence authenticity and evidence sufficiency can be reported separately.
2. Category coverage can be checked without ingesting raw observations.
3. Distinct trusted domains can be counted separately from evidence categories.
4. Purpose-bound linkage references can reduce accidental cross-context correlation, but do not guarantee unlinkability.

## Synthetic method

The prototype uses Ed25519 signatures and SHA-256 commitments. Tests cover valid multi-domain coverage, missing evidence, expiry, future issue times, linkage mismatch, purpose mismatch, issuer/domain mismatch, unknown issuers, tampering, duplicate delivery, one-provider multi-category evidence and unrelated linkage references. No DNA sequences, biometric templates, call records, precise coordinates or device telemetry are generated or stored.

## Security and privacy

Signatures authenticate the attestation transcript and issuer key control, not the underlying event. Trust-registry configuration and issuer onboarding are critical assumptions. Digests of low-entropy data may be guessed. Linkage references can become correlation handles; use purpose-specific, short-lived, access-controlled references. Distinct domain names do not prove independent ownership or infrastructure. A dishonest issuer can sign false evidence. Expiry depends on a trustworthy verifier clock; nonce replay prevention and durable status/revocation are not yet integrated.

## Limitations

No W3C VC serialization, BBS/ZK proofs, issuer discovery, key rotation/revocation, transparency logs for trust-registry changes, proof of source independence or legal consent workflow. No proof of human identity, DNA matching, location accuracy, call attribution or device ownership. Coverage satisfaction is only a statement about supplied attestations under the supplied trust configuration.

## Conclusion

CPIE-016 separates evidence authenticity, category coverage and source-domain diversity. It allows GILTS to ask whether evidence from expected domains is present without collecting raw observations. It deliberately refuses to turn coverage into a claim that a person has been identified.

## Open questions

1. How can trust-registry updates be versioned and independently witnessed?
2. Can selective disclosure expose only a predicate such as valid laboratory attestation without revealing correlatable metadata?
3. How can domain independence be audited beyond distinct domain names?
4. What revocation and freshness semantics are needed when a provider disappears?
5. How should an authorized linkage service issue and revoke purpose-bound linkage references?

## References

- W3C, Verifiable Credentials Data Model v2.0 (Recommendation, 2025): https://www.w3.org/TR/vc-data-model-2.0/
- W3C, Verifiable Credential Data Integrity 1.0 (Recommendation): https://www.w3.org/TR/vc-data-integrity/
- W3C, Verifiable Credential Data Integrity 1.1 (Working Draft, 5 December 2026): https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261205/
- NIST, SP 800-63-4 Digital Identity Guidelines (2025): https://csrc.nist.gov/pubs/sp/800/63/4/final
- NIST, SP 800-63A-4 Identity Proofing and Enrollment (2025): https://csrc.nist.gov/pubs/sp/800/63/A/4/final
- NIST, SP 800-63C-4 Federation and Assertions (2025): https://csrc.nist.gov/pubs/sp/800/63/C/4/final

## Validation result

The full repository CI passed **184 tests in 7.912 seconds**, including 13 CPIE-016 synthetic tests. Run: https://github.com/Iamgetty/GILTS/actions/runs/47694820940. This is software test evidence only, not field validation or an independent security audit.

This is a research prototype, not an independently reviewed standard or production identity system.
