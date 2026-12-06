# R015 — Privacy-Preserving Identity Continuity and Selective Disclosure

**Protocol track:** CPIE-005  
**Status:** Research draft and synthetic prototype  
**Date:** 2026-12-06

## Abstract
This paper investigates whether GILTS can support continuity verification without presenting a universal identity reference or disclosing a complete attribute record to every verifier. It separates two mechanisms: deterministic context-scoped pseudonymous references and selectively disclosed, issuer-signed attribute commitments. A holder reveals selected claims with salts that open the commitments and signs a verifier-specific nonce and audience binding. The prototype demonstrates integrity, issuer authenticity, holder-key possession, freshness and minimal claim release for synthetic data. It is not a zero-knowledge proof system, an implementation of SD-JWT or W3C BBS, or a claim of unlinkability against all observers.

## Research question
Can one enrolled identity present different verifier-scoped references and reveal only selected authenticated claims while preserving verifiable credential integrity and resistance to simple replay?

## Related work and prior art
1. **SD-JWT, RFC 9901 (November 2025):** uses salted disclosure digests for selectively disclosable JWT claims; a holder presents only selected disclosures. Optional key binding ties a presentation to holder-controlled key material and can bind a nonce and audience. This is directly relevant prior art. GILTS must not claim to invent salted selective disclosure.
2. **OpenID Connect Core 1.0, Section 8.1:** pairwise subject identifiers provide a different subject value per sector/client to reduce cross-client correlation. This is established prior art; GILTS must not claim to invent pairwise identifiers.
3. **W3C Data Integrity BBS Cryptosuites v1.0:** current document found during research is a Candidate Recommendation Draft dated 10 September 2026. It describes selective disclosure and unlinkable derived proofs using BBS signatures. Its status is a draft, not a W3C Recommendation.
4. **W3C Verifiable Credentials Data Integrity 1.1:** current working draft describes base proof, derived proof and verification approaches for selective disclosure. GILTS should evaluate interoperability rather than create a competing format without reason.

## Definitions
- Contextual reference: deterministic pseudonym derived for a specific relying-party context.
- Selective credential: issuer-signed set of commitments to individual claims, with holder public-key binding.
- Disclosure: a claim value and salt that open one commitment.
- Holder binding: signature by the holder key over a verifier-specific presentation.
- Freshness challenge: verifier nonce that prevents acceptance of a previously captured presentation when correctly checked.
- Zero-knowledge proof: a cryptographic proof that establishes a statement without revealing the underlying witness. The current prototype does not implement this.

## Hypotheses
H1: A holder can reveal a subset of issuer-authenticated claims without revealing unreleased claim values.
H2: A verifier-specific pseudonym can reduce direct cross-service identifier correlation when the holder secret remains protected and contexts are distinct.
H3: Binding presentation to verifier audience, nonce and holder key can mitigate simple replay and credential theft.
H4: These mechanisms do not prevent correlation through metadata, shared attributes, colluding verifiers or compromised holder secrets.

## Proposed model

### A. Contextual pseudonymous reference
Compute an HMAC-SHA-256 value from a holder-controlled secret and a domain-separated context containing protocol version, scope and relying-party identifier. Same context yields a stable reference; different contexts yield different references. The secret is never sent to the relying party.

This is a simplified research primitive, not an interoperable OpenID Connect pairwise subject implementation. It requires secure secret provisioning, rotation and recovery; if the secret is exposed, contexts may become linkable.

### B. Selective claim commitments
For each attribute, generate an independent 256-bit random salt and commit to a domain-separated canonical representation of claim name, value and salt. The issuer signs the ordered commitment set, validity interval and holder public key. The holder stores the claim values and salts.

### C. Presentation
The holder sends only selected claim values and salts, plus the signed credential and a holder signature over the credential digest, disclosed claims, verifier identifier and fresh nonce. The verifier checks issuer trust, credential validity, commitment openings, required attributes, audience, nonce and holder signature.

This prototype is deliberately a salted-commitment design. It is not a full SD-JWT serializer, JWT/JWS profile, BBS proof or zero-knowledge proof.

## Method
Use synthetic issuer and holder Ed25519 keys, fabricated attributes, independent random salts and verifier challenges. Test selective release, multiple disclosures, missing required claims, wrong audience, wrong nonce, expiry, unknown issuer, tampered value, altered holder proof, wrong holder key and pairwise-reference separation.

## Results
The implementation adds 15 unit tests. GitHub Actions completed successfully: 57 total repository tests passed, including all 15 CPIE-005 cases. This is software test evidence, not an independent cryptographic audit. No performance or privacy field trial is claimed.

## Security and privacy analysis
- Low-entropy values are vulnerable to guessing if salts are exposed; random salts make precomputation harder but do not make the claim value secret after disclosure.
- The issuer signature authenticates commitments, not the truth of the attributes.
- Holder key binding helps show possession of the key; it does not prove which human is operating the device.
- A nonce must be unpredictable, single-use and tracked by the verifier. This prototype accepts an expected nonce but does not implement a nonce service or replay database.
- Audience binding limits presentation to the intended verifier identifier, but verifier identity governance remains external.
- Pairwise pseudonyms are not unlinkable if contexts are reused, the secret is compromised, attributes are identifying, or timing/network metadata correlates sessions.
- A stable per-verifier pseudonym still enables longitudinal tracking by that verifier. An ephemeral identifier may be preferable when repeat recognition is unnecessary.
- Credential revocation, status freshness, holder secret rotation, secure storage and recovery are not implemented.
- Side channels, coercion, device compromise and collusion are out of scope for this prototype.

## Limitations
The implementation does not implement zero-knowledge range proofs, predicates such as age-over-18 without revealing age, BBS signatures, SD-JWT serialization, anonymous credentials, revocation accumulators, trusted hardware, or biometric/DNA matching. It is not production-ready and has not undergone independent cryptographic review.

## Experiment plan
1. Measure pseudonym separation and stability across contexts and secret rotations.
2. Evaluate correlation from overlapping attributes and metadata.
3. Compare salted commitments with SD-JWT and BBS derived proofs.
4. Prototype age/range predicates with a reviewed ZK library rather than custom cryptography.
5. Model verifier collusion and context governance.
6. Add nonce issuance, replay tracking and revocation freshness.
7. Evaluate recovery when holder secret is lost or compromised.
8. Compare proof size, verification time and mobile-device cost.

## Conclusion
CPIE-005 provides a first executable privacy layer: context-scoped pseudonymous references and selective authenticated claim disclosure. It demonstrates a limited property—verifiers need not receive every claim. It does not yet prove arbitrary statements about hidden claims. Genuine zero-knowledge predicates, robust unlinkability and production credential interoperability remain open research.

## Open questions
1. Should GILTS use SD-JWT, BBS-derived proofs or a hybrid profile?
2. How can a verifier prove a predicate such as age threshold without receiving date of birth?
3. How should contextual references rotate without losing authorized continuity?
4. Can authorized cross-system continuity be proven without a global correlation key?
5. How should revocation and deletion work without creating a global status-tracking beacon?
6. Can a privacy-preserving proof bind DNA-lab attestation to a credential without disclosing DNA sequence or raw biometric data?

## References
- RFC 9901, Selective Disclosure for JSON Web Tokens (SD-JWT), November 2025: https://www.rfc-editor.org/rfc/rfc9901.html
- OpenID Connect Core 1.0, Section 8.1 Pairwise Identifier Algorithm: https://openid.net/specs/openid-connect-core-1_0.html
- W3C Data Integrity BBS Cryptosuites v1.0, Candidate Recommendation Draft, 10 September 2026: https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/
- W3C Verifiable Credential Data Integrity 1.1 Working Draft: https://www.w3.org/TR/vc-data-integrity-1.1/

Working draft; not peer-reviewed, not a security certification, not a novelty or patentability opinion.
