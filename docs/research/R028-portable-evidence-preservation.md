# R028 — Portable Evidence Preservation and Offline Verification

**Protocol:** CPIE-018  
**Status:** research draft and synthetic package-integrity prototype

## Abstract
This work asks whether a verifier can inspect a portable evidence package without contacting the original evidence provider. CPIE-018 defines a signed archive manifest binding evidence bytes to issuer-attestation, historical key-status, timestamp-token and witness-package artifacts by SHA-256 digests. The prototype verifies manifest signature, required artifact presence and byte integrity. It does not interpret the cryptographic validity or semantics of attached artifacts. It demonstrates portable package integrity, not complete long-term validation.

## Research question
Can a self-contained archive preserve evidence and the trust material required for later independent evaluation after the source provider becomes unavailable?

## Definitions
- Evidence payload: original or minimized bytes whose integrity is preserved.
- Issuer attestation: signed statement binding an issuer to an evidence commitment.
- Historical key-status history: authenticated key status at relevant times.
- Time evidence: independent proof of existence/time.
- Witness evidence: checkpoint receipts and transparency proofs.
- Archive signer: package assembler; not automatically the original issuer.
- Offline verification: use of archive plus locally provisioned trust anchors and policy, not trust-free verification.

## Related work
RFC 3161 timestamps a hash imprint and can establish that data existed before a stated time. Its trust still depends on TSA validation and supporting status evidence. CPIE-018 carries the token as an opaque artifact; parsing and verification are future work. [1]

W3C Verifiable Credentials Data Model 2.0 expects verification material, signature validity and credential status/freshness to be considered. A signature alone is not a complete historical validation package. [2]

The Update Framework already defines signed versioned metadata and rollback/freeze protections. CPIE-018 should carry validated registry snapshots rather than recreate TUF. [3]

RFC 9162 defines Merkle transparency structures and consistency proofs. CPIE-018 can carry such proof material but does not verify it in this milestone. [4]

## Hypotheses
1. A canonical signed manifest can bind a fixed set of evidence and trust artifacts.
2. Package integrity can be checked without contacting the original provider.
3. Historical validity requires independently trusted time, issuer-key status and policy; integrity alone is insufficient.
4. Missing mandatory material must produce an explicit incomplete result.

## Model
The manifest binds protocol/version, archive/evidence IDs, policy ID, archive assembly time, signer key ID and sorted role-to-SHA-256 digests. Required roles are evidence, issuer attestation and key-status history. Optional roles are timestamp token and witness bundle. The manifest is signed with Ed25519 over canonical JSON.

## Method and experiment design
Implementation: src/gilts_continuity/cpie018.py. Tests cover offline package verification, untrusted signer, manifest and artifact tampering, missing required history, optional artifact absence, extra/duplicate roles, unsupported version and invalid creation input.

## Measured results
Ten CPIE-018 tests were added. Full repository CI passed **205 tests in 13.493 seconds** (run 47697690557). This validates the synthetic test suite, not field behavior or independent security. No field experiment or independent cryptographic review has occurred.

## Security and privacy
- SHA-256 detects byte changes under collision-resistance assumptions; it does not prove truth or origin.
- Ed25519 proves archive-key control, not archive signer trust or evidence truth.
- A compromised archive key can sign fabricated manifests.
- Offline verification depends on locally provisioned trust anchors and policy.
- Archives may expose sensitive material; production design needs encryption, purpose limitation, selective disclosure, retention and deletion controls.
- Public hashes of low-entropy evidence can enable guessing.
- Provider disappearance does not invalidate historical evidence; archive integrity does not cure issuer compromise.

## Limitations
No RFC 3161/CMS parser, X.509 chain/CRL validation, W3C credential-status evaluation, TUF validator, Merkle proof verification, live witness check, trusted clock, rollback-resistant local state, archive encryption, retention enforcement or legal-admissibility analysis. The signed created_at value is only an archive-signer claim, not trusted time. Synthetic data only.

## Discussion and conclusion
A durable archive should preserve evidence and the historical trust material required to evaluate it, not merely preserve a signature or rely on a live provider API. CPIE-018 establishes a minimal portable bundle-integrity layer. It is not a complete archival validation system and does not invent timestamps, credentials, transparency logs or archival signatures.

## Open questions
1. Canonical JSON versus deterministic CBOR or a container with signed manifest?
2. How should multiple timestamp authorities and witness providers be represented?
3. How should algorithm deprecation and re-timestamping preserve original evidence?
4. What is the minimum offline trust-anchor update mechanism?
5. How can selective disclosure coexist with complete provenance?

## References
1. C. Adams et al., [RFC 3161 — Time-Stamp Protocol](https://www.rfc-editor.org/rfc/rfc3161), 2001; updated by RFC 5816.
2. W3C, [Verifiable Credentials Data Model v2.0](https://www.w3.org/TR/vc-data-model/), Recommendation, 15 May 2025.
3. [The Update Framework Specification](https://theupdateframework.github.io/specification/latest/).
4. IETF, [RFC 9162 — Certificate Transparency Version 2.0](https://www.rfc-editor.org/rfc/rfc9162), 2021.
