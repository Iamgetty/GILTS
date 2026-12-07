# R016 — Zero-Knowledge Predicate Proofs for Privacy-Preserving Identity

**Status:** Research and experimental integration draft. A synthetic AnonCreds v1 predicate-proof flow is implemented and exercised in CI; production suitability is not established.

## Abstract

This paper investigates how GILTS can verify that an identity credential satisfies a condition without disclosing the underlying attribute. It now includes a reproducible synthetic integration using the Hyperledger AnonCreds v1 Python wrapper: a holder proves an age threshold, the verifier checks the proof, and a different verifier context is rejected. Examples include proving that a credential holder meets an age threshold, is eligible for a service, or holds a valid authorization. The paper distinguishes selective disclosure from zero-knowledge predicate proofs, surveys the Hyperledger AnonCreds and W3C BBS directions, and proposes a cryptographic-engine-independent request contract for the GILTS Continuity Proof and Identity Engine (CPIE).

The paper also considers DNA-laboratory attestations. It proposes that a qualified laboratory issue a narrowly scoped signed attestation after a consented sample collection and validated analysis. A proof of credential possession or predicate satisfaction does not itself establish that the sample was collected from the claimed person, that the laboratory was trustworthy, or that the underlying biological conclusion is correct.

## 1. Research question

Can a verifier establish that a credentialed subject satisfies a defined predicate while learning no more than the truth of that predicate and the minimum context required to validate it?

## 2. Definitions

- **Selective disclosure:** the holder reveals chosen credential claims while withholding others.
- **Predicate proof:** the holder proves a statement about a hidden value, such as integer attribute (a \geq k), without revealing (a).
- **Zero knowledge:** the proof reveals no information beyond what follows from the statement being true, under the scheme's formal security definition.
- **Issuer:** an authority that issues a credential and signs its claims.
- **Holder:** the party controlling the credential and producing a presentation.
- **Verifier:** the party checking a presentation against a request and trust policy.
- **DNA laboratory attestation:** a signed claim by a laboratory about a specified test process and result; it is not the raw DNA sequence and is not by itself proof of the subject's real-world identity.

## 3. Related work and standards

### 3.1 Hyperledger AnonCreds

The AnonCreds v1.0 specification defines predicate requests over integer attributes with operators such as `>=`, `>`, `<=`, and `<`. Its documented example permits proving an age threshold from a date-of-birth-derived integer without disclosing the date of birth. It also describes proof properties including completeness, soundness and zero knowledge.

The AnonCreds project provides a Rust implementation and language wrappers, including Python. GILTS now has an optional, pinned integration with the `anoncreds==0.2.3` Python wrapper. The package page identifies the wrapper as supporting credential issuance, presentation and verification; its latest listed release is 13 November 2025. PyPI lists Linux x86-64 and ARM64 wheels, but reports no provenance metadata for the release files. This is a material supply-chain limitation: the package is used only as an isolated research dependency and is not approved for production. The AnonCreds project describes itself as an incubating LFDT project with v1 implementation work and ongoing v2 work. Re-evaluate maintenance, provenance, release cadence, security policy and independent review before any deployment.

### 3.2 W3C BBS Cryptosuites

The W3C Data Integrity BBS Cryptosuites v1.0 document is a Candidate Recommendation Draft dated 10 September 2026. It describes selective disclosure and unlinkable derived proofs. This is highly relevant to privacy-preserving credential presentations, but it must not be represented as a general arbitrary range-proof engine. Its draft status and implementation requirements must be monitored.

### 3.3 Existing CPIE-005 implementation

CPIE-005 currently uses salted commitments, selective openings and a holder signature. It is not a zero-knowledge proof system. It does not prove arbitrary predicates over hidden attributes. CPIE-006 must not relabel CPIE-005 as ZK.

## 4. Hypotheses

1. A verifier can request a bounded predicate over an issuer-signed integer claim without receiving the claim's underlying value, when a suitable anonymous-credential proof system is used.
2. GILTS can define a stable request envelope independent of a specific proof backend.
3. A DNA-related claim can be minimized to a laboratory-signed attestation, but the assurance depends on sample collection, chain of custody, laboratory competence, test method and credential issuance governance.
4. Reducing attribute disclosure does not automatically prevent correlation through issuer keys, timestamps, verifier identifiers, network metadata or repeated interactions.

## 5. Proposed architecture

CPIE-006 separates five functions:

1. **Request construction:** verifier specifies credential type, claim name, operator, threshold, issuer trust policy, verifier audience, nonce and validity window.
2. **Credential issuance:** trusted issuer signs the source credential. The holder's secret values remain under holder custody.
3. **Proof generation:** a reviewed backend generates a predicate proof from the credential and request.
4. **Proof verification:** verifier checks the proof, issuer trust, request binding, nonce, audience, expiry and revocation/status policy.
5. **Continuity binding:** CPIE may bind a proof result to an authorized identity-continuity event without exposing a global identifier to every verifier.

The request envelope is not itself a proof. A cryptographic backend must provide the actual soundness and zero-knowledge guarantees. The current GILTS adapter derives the AnonCreds challenge nonce from a domain-separated hash of the canonical CPIE request digest, binding the backend challenge to the GILTS verifier ID, threshold, credential type, validity window and random nonce.

## 6. Predicate request model

A request contains:
- protocol version;
- credential type;
- integer attribute name;
- permitted comparison operator;
- integer threshold;
- verifier identifier / audience;
- unpredictable one-time nonce;
- issue and expiry timestamps;
- optional issuer allowlist and status policy.

The first implementation supports only integer predicates. Date-of-birth interpretation must be defined by the credential schema and verifier policy. A raw date string must not be compared lexicographically or treated as an integer without a documented encoding.

The request nonce must be unpredictable, single-use and tracked by the verifier. Expiry alone does not prevent replay. A verifier must reject a previously consumed nonce.

## 7. DNA privacy model

A DNA-related workflow is separated into distinct trust steps:

1. The participant gives informed, specific consent for the stated purpose.
2. An authorized collector verifies the participant and records collection provenance.
3. A qualified laboratory receives and processes the sample under documented chain-of-custody controls.
4. The laboratory issues a signed, minimal attestation describing the test method/version, purpose, result category, issuer identity, sample reference commitment, issue time and validity/status information.
5. A holder may present a privacy-preserving proof that a valid laboratory credential contains a permitted claim.

The raw sequence, genotype profile and unnecessary sample identifiers must not be placed in ordinary CPIE presentations. The laboratory's signing key and accreditation/status must be independently governed.

A cryptographic proof can establish that an attestation was signed and that a claim satisfies a predicate. It cannot, by itself, prove that the sample came from the named person, that collection was not substituted, that twins are distinguishable, or that the laboratory's scientific conclusion is correct. Those are biological, operational and governance questions.

## 8. Security and privacy requirements

- Use an established, reviewed proof system; do not implement custom elliptic-curve or pairing cryptography.
- Bind every proof to the verifier audience and fresh nonce.
- Enforce one-time nonce consumption and replay detection.
- Define credential expiry, revocation and status freshness.
- Minimize stable identifiers and high-resolution timestamps.
- Consider issuer/verifier collusion and cross-context correlation.
- Separate holder key possession from proof of a real-world human identity.
- Protect holder secrets and credential material at rest.
- Define recovery and compromised-issuer procedures.
- Make proof failure fail closed.
- Record only the minimum audit event necessary; avoid retaining raw DNA or unnecessary personal attributes.

## 9. Experiment plan

**Experiment A — Predicate correctness:** use synthetic credentials with integer attributes and test values below, equal to and above a threshold.

**Experiment B — Soundness negative cases:** attempt to prove a false predicate, alter the request threshold, use an untrusted issuer and modify proof bytes.

**Experiment C — Context binding:** replay a valid proof under a different verifier ID, nonce or request digest.

**Experiment D — Revocation and freshness:** test expired credentials, revoked credentials, stale status and consumed nonces.

**Experiment E — Disclosure audit:** inspect verifier-visible presentation fields and ensure the hidden integer is absent.

**Experiment F — DNA attestation fixture:** use synthetic laboratory attestations only; no real DNA samples, sequences or genetic profiles.

No experiment may claim production security from unit tests alone.

## 10. Initial experimental results

The repository's latest GitHub Actions run for the native integration reported **80 tests passed**. The two backend integration tests established that:

- a synthetic holder credential with age 25 can produce a genuine AnonCreds predicate presentation for `age_years >= 18`;
- the boundary case age 18 satisfies `age_years >= 18`;
- the verifier accepts the valid presentation;
- the presentation's requested-proof structure contains the predicate referent without revealing any requested attributes;
- a false predicate (`age_years >= 18` for a synthetic age of 16) cannot be presented;
- reusing the presentation against a request bound to a different verifier context does not verify.

These tests are synthetic and run issuer, holder and verifier roles in one process. They are not a distributed deployment, an independent audit or a formal security proof. The challenge-binding, equality-boundary and in-memory replay-guard refinements passed GitHub Actions run 47648415718 against code commit 18d93618f49a010e8ffe487b624409d6161fa1d7 (80 tests total). The six new replay-guard tests cover duplicate use, verifier scoping, expiry, pruning, concurrent consumption and attempts to reuse a nonce with a changed threshold.

## 11. Limitations and open questions

- The experiment uses a single-process synthetic issuer/holder/verifier setup; independent services, key custody and network transport are not implemented.
- Revocation, credential status freshness, durable cross-process one-time nonce consumption, signed request transport, and durable trust registries are not implemented. GILTS now has an atomic in-memory replay guard, but its state is lost on process restart.
- The AnonCreds Python wrapper's exact API, version compatibility, platform support and maintenance posture require continued review.
- BBS selective disclosure and integer predicate proofs solve related but different problems.
- Revocation, trust registry, issuer governance and cross-border legal recognition remain unresolved.
- DNA collection and interpretation require independent scientific and legal governance.
- Privacy depends on the entire interaction, not only the proof primitive.

## 12. Conclusion

CPIE-006 now has a working synthetic proof-generation and verification experiment through the AnonCreds v1 backend. This is a meaningful move beyond the request-contract scaffold: a hidden integer predicate is proven and checked using an established library. The contribution under investigation is GILTS's request binding, continuity integration and privacy policy around existing proof technology—not the invention of zero-knowledge proofs or AnonCreds. Production adoption remains blocked on supply-chain review, independent cryptographic assessment, revocation/status design, multi-party architecture and governance.

## References

1. Hyperledger AnonCreds Specification: https://anoncreds.github.io/anoncreds-spec/
2. Hyperledger AnonCreds project and implementations: https://github.com/anoncreds/
3. AnonCreds Rust implementation and wrappers: https://github.com/anoncreds/anoncreds-rs
4. AnonCreds Python package and release metadata (0.2.3; release files show no PyPI provenance): https://pypi.org/project/anoncreds/
5. AnonCreds v1 Python wrapper source and demo: https://github.com/anoncreds/anoncreds-rs/tree/main/wrappers/python
6. Hyperledger AnonCreds project status and governance: https://github.com/anoncreds/
7. W3C Data Integrity BBS Cryptosuites v1.0, Candidate Recommendation Draft, 10 September 2026: https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/
8. W3C BBS publication history: https://www.w3.org/standards/history/vc-di-bbs/
9. GILTS CPIE-005: ../protocols/CPIE-005.md
