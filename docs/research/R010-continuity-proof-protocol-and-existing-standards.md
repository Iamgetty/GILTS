# R010 — Continuity Proof Protocol and Existing Standards

**Status:** Initial source-backed research note, 6 December 2026. Not a completed novelty or patentability opinion.

## Research question
Which parts of GILTS continuity research are already addressed by digital identity standards and transparency systems, and where might a GILTS-specific protocol contribution remain?

## Established related work

### W3C Verifiable Credentials Data Model v2.0
The W3C Recommendation (15 May 2025) defines a data model for issuer claims, holders and verifiers, including security and privacy considerations. It is directly relevant to credential representation and presentation. It does not, by itself, define GILTS's full cross-domain continuity model linking biological attestations, telecom events, location evidence and device interaction.
Source: https://www.w3.org/TR/vc-data-model/

### NIST SP 800-63-4
NIST's final Digital Identity Guidelines (July 2025) cover identity proofing, authentication and federation, including enrollment, authenticators and related assertions. This is a foundational reference for assurance levels and lifecycle controls. GILTS should map its enrollment and verification design against the applicable parts rather than inventing terminology for established controls.
Source: https://csrc.nist.gov/pubs/sp/800/63/4/final

### OpenID for Verifiable Credential Issuance 1.0
The OpenID Foundation approved the final specification on 16 September 2025. It defines an OAuth-protected API for issuing verifiable credentials and supports credential formats including W3C VCDM. It is relevant to a future GILTS issuance interface, not proof that GILTS's overall architecture is novel.
Source: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html

### RFC 9162 — Certificate Transparency v2.0
RFC 9162 specifies append-only Merkle-tree logging and mechanisms to audit inclusion and consistency for certificate transparency. It is a useful prior art baseline for tamper-evident event commitments. It also discusses limitations such as inconsistent views by a misbehaving log. GILTS must not claim that hash-linked event history or Merkle transparency is itself a new invention.
Source: https://www.rfc-editor.org/rfc/rfc9162.html

## Preliminary gap analysis

| Capability | Existing foundation | GILTS research opportunity |
|---|---|---|
| Credential claims and presentation | W3C VC Data Model | Define a carefully scoped continuity profile across GILTS evidence domains |
| Identity proofing and assurance | NIST SP 800-63-4 | Map biological and device evidence into lawful, purpose-bound assurance claims |
| Credential issuance API | OpenID4VCI 1.0 | Explore interoperable issuance/rotation lifecycle if justified |
| Append-only tamper evidence | RFC 9162 / Merkle transparency | Evaluate privacy-preserving continuity checkpoints and fork detection |
| Cross-domain identity continuity | Requires broader system composition | Formalize semantics, trust boundaries, recovery and evidence non-equivalence |

This is a preliminary architectural gap analysis, not a claim of novelty. A full literature, patent and standards search is still required.

## Implications for CPIE-001

The first prototype uses Ed25519 signatures, SHA-256 digests and a previous-digest chain. Those are established cryptographic building blocks. The protocol contribution to investigate is the precise lifecycle and trust semantics for rotating context-specific identifiers, authorized transitions, revocation, recovery and cross-domain evidence assertions.

## Next experiments
1. Compare simple hash-linked records with Merkle checkpoints.
2. Add independent trusted-key verification.
3. Define external checkpoint freshness to detect stale valid prefixes.
4. Model key rotation and revocation.
5. Measure disclosure and correlation risk under rotating pseudonyms.
6. Map the design to W3C VC and NIST identity assurance concepts.

## References
- W3C, Verifiable Credentials Data Model v2.0, Recommendation, 15 May 2025: https://www.w3.org/TR/vc-data-model/
- NIST SP 800-63-4, Digital Identity Guidelines, final, July 2025: https://csrc.nist.gov/pubs/sp/800/63/4/final
- OpenID Foundation, OpenID for Verifiable Credential Issuance 1.0, final, 16 September 2025: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html
- RFC 9162, Certificate Transparency Version 2.0, December 2021: https://www.rfc-editor.org/rfc/rfc9162.html
