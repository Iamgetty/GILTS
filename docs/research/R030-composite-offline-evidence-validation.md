# R030 — Composite Offline Validation of Portable Identity Evidence

**Research identifier:** R030  
**Protocol workstream:** CPIE-020  
**Status:** Composite orchestration and CPIE-021 witness binding implemented; genuine TSA fixture pending  
**Scope:** Synthetic, offline verification of an archived evidence package and its historical trust context

## Abstract

GILTS has separate prototypes for archive integrity (CPIE-018), RFC 3161 timestamp-token validation (CPIE-019), historical issuer-key status evaluation (CPIE-017), and witnessed checkpoint mechanisms. Separate successful checks are not automatically a coherent validation result: each check has a different subject, trust assumption and failure mode. This paper specifies a conservative composition layer that reports those dimensions independently and derives an overall outcome without treating a valid signature, timestamp, archive manifest or witness quorum as proof that the underlying observation is true.

## Research question

Can GILTS combine offline archive-integrity, timestamp, issuer-key-history and independently supplied witness-verification results into one reproducible report that preserves missing evidence, trust ambiguity and contradictions rather than silently converting them into success?

## Definitions

- **Package integrity:** whether archive signature and artifact digests match the trusted archive signer and declared manifest.
- **Timestamp validity:** whether an RFC 3161 token validates under explicit trust anchors, at a defined validation time, against the exact archive commitment digest.
- **Issuer-key history:** whether the supplied authenticated status-event chain establishes the issuer key's status at the timestamped signing time.
- **Witness validation:** whether an independently evaluated witness/checkpoint result supports the exact archive commitment under an explicit witness trust policy.
- **Evidence truth:** whether the underlying biological, communication, location or device observation accurately describes the real world. CPIE-020 does not establish this.
- **Composite report:** a structured set of independent component outcomes and a conservative aggregate status.

## Related work and existing components

CPIE-020 composes existing GILTS work rather than claiming to invent its cryptographic primitives:
- CPIE-017: signed issuer-key status histories and time-scoped historical evaluation.
- CPIE-018: signed archive manifest and offline artifact-integrity checking.
- CPIE-019: pyHanko-backed RFC 3161 token validation with explicit roots and network fetching disabled.
- CPIE-008/010/011/012/013: witnessed checkpoints, Merkle consistency, signed tree heads, witness floors and gossip observations.
- RFC 3161 defines timestamp tokens and timestamp message imprints. The timestamp proves a digest existed by a time asserted by the TSA, subject to trust validation; it does not prove the truth of the committed evidence.
- RFC 9162 defines transparency-tree hashing and consistency proofs; it does not itself define a complete global witness-consensus system.

## Hypotheses

1. A typed composition layer can preserve the result of each verifier without conflating their trust semantics.
2. A single aggregate valid outcome should require every mandatory layer to pass under explicit policy.
3. Missing, ambiguous and contradictory evidence should remain distinguishable from cryptographic invalidity.
4. The verifier can operate offline when all required artifacts, trust anchors, revocation material and witness evidence are packaged locally.
5. The composite report can be deterministic for identical package bytes, trust configuration, policy and validation time.

## Proposed model

The verifier consumes:
1. An EvidenceArchive and trusted archive-signer keys.
2. Explicit TSA trust roots, archived CRLs/OCSP material, a timezone-aware validation time and a policy-defined expected archive commitment imprint.
3. The issuer's signed key-status history, registry verification keys and the signing time obtained only from an accepted timestamp result.
4. Detached CPIE-021 witness attestations tied to the same archive commitment, identity/purpose scope and verifier challenge.
5. A versioned policy defining required layers, accepted TSA roots, issuer registry trust, witness quorum and freshness thresholds.

### Binding rule

The timestamp must cover a stable commitment to the archive, not merely a detached evidence payload whose surrounding manifest can later be changed. The commitment definition must be versioned and domain-separated. It should bind the archive manifest transcript and archive signature; artifact bytes are already bound by manifest digests. CPIE-020 implementation must add a public canonical commitment helper and test that any change to the manifest, signature or artifact changes the commitment.

The expected timestamp imprint is computed locally from this archive commitment. The timestamp token itself is not included in the commitment, avoiding a circular digest.

### Validation sequence

1. Validate archive format, manifest signature, required artifact roles and artifact digests.
2. Compute the archive commitment only after archive integrity is established.
3. If timestamp is required, validate the RFC 3161 token against the commitment digest using explicit trust anchors and offline revocation material. Reject missing, invalid or ambiguous timestamp evidence as distinct states.
4. Extract the claimed signing time only from a successfully validated timestamp token.
5. Verify the issuer-key history and evaluate the issuer key at that signing time. Do not substitute archive creation time, local wall-clock time or an unsigned genTime.
6. Verify witness evidence independently and confirm that it commits to the same archive commitment and identity/purpose scope.
7. Produce a component-by-component report and derive the aggregate outcome from policy.

## Aggregate outcome vocabulary

- valid: every required component is valid and bound to the same archive commitment and policy scope.
- invalid: cryptographic integrity, signature, imprint, scope or required trust check definitively fails.
- incomplete: required artifacts or required verifier inputs are absent.
- historically_ambiguous: key compromise time, trust-history chronology or conflicting historical records prevent a reliable conclusion.
- untrusted_time: no acceptable trusted timestamp exists where policy requires one.
- witness_unconfirmed: witness proof is required but absent, stale, conflicting or insufficient.
- policy_rejected: cryptographic checks may pass, but the selected policy does not accept the issuer, TSA, algorithm, evidence category or witness set.
- valid_with_optional_gaps: all mandatory checks pass but optional evidence layers are absent; this status must never be mapped to valid without policy explicitly making those layers optional.

The report must retain each layer's native status and explanation. An aggregate status must not erase a lower-level failure or ambiguity.

## Threat model and security analysis

Threats include archive substitution, manifest tampering, timestamp-token substitution, wrong-imprint reuse, TSA certificate compromise, missing or stale revocation material, issuer-key compromise, fabricated key-status chronology, witness equivocation, witness rollback, identity-scope confusion, policy downgrade and inconsistent validation times.

Mitigations include domain-separated archive commitments, explicit roots, network fetching disabled, timestamp-to-commitment binding, signed historical key-status events, strict identity/purpose scope matching, independently verified witness inputs and a versioned policy identifier.

Residual assumptions include trust-anchor correctness, archive signer enrollment, TSA trust governance, registry-key custody, witness independence, availability and integrity of archived revocation material, and correct local validation time. Distinct witness IDs do not prove independent administration. A trusted timestamp does not prove observation truth.

## Experiment design

Synthetic test matrix:
- valid archive + valid timestamp + active issuer key + matching witness quorum;
- changed artifact, manifest or archive signature;
- timestamp for a different digest;
- timestamp missing while required;
- timestamp token malformed or untrusted;
- missing CRL/OCSP under hard-fail policy;
- issuer key active, retired, compromised before signing, compromised after signing, unknown compromise time and conflicting status events;
- missing, stale, forked or wrong-scope witness evidence;
- witness evidence for a different archive commitment;
- policy downgrade and unsupported policy version;
- offline execution with network access disabled;
- repeat validation under identical inputs for deterministic report equality.

A genuine TSA-signed fixture is required before claiming end-to-end cryptographic validation. Mocked validator tests are useful for composition and control-flow testing only.

## Privacy and data minimization

The verifier should process only the archive artifacts and trust metadata required by policy. It should not ingest raw DNA, voice recordings, precise location histories or device contents unless a separate lawful and consented evidence pipeline explicitly requires them. Reports should expose evidence identifiers and commitments rather than raw observations. Linkage references must be purpose-scoped and must not be treated as proof that two evidence domains concern the same person without an authorized linkage process.

## Limitations

This design does not provide global consensus, automatic conflict adjudication, a secure hardware root, rollback-proof local storage, proof of biological identity, location truth, telecom truth, device-owner attribution or legal admissibility. It does not claim novel timestamping, PKI, Merkle trees, Ed25519, witness quorums or credential formats. The commitment primitive has been implemented and unit tests added. No composite orchestration result or end-to-end TSA validation is claimed yet.

## Conclusion

CPIE-020 should be a conservative verifier orchestrator, not a new trust oracle. Its value is the explicit composition and preservation of independent evidence dimensions, especially when historical evidence survives the original provider. The core research test is whether the verifier can refuse false certainty under missing, stale, contradictory and compromised trust material.

## Open questions

1. Should timestamp commitment bind the exact archive signature bytes as well as the manifest transcript? This proposal says yes.
2. What policy format should be canonical and signed?
3. Which timestamp algorithms and TSA certificate profiles should be accepted?
4. How are archived CRLs/OCSP freshness and historical validity evaluated without network access?
5. How are witness observations bound to archive commitment and identity/purpose scope?
6. How should multiple valid but conflicting witness histories be reported without automatic winner selection?
7. Which independent trust anchors should govern archive signers, TSAs, issuer registries and witnesses?

## References

- Adams, C. et al., RFC 3161, Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP), IETF.
- RFC 5816, ESSCertIDv2 Update to RFC 3161.
- RFC 9162, Certificate Transparency Version 2.0, IETF.
- pyHanko v0.37.0 API documentation, validate_tst_signed_data and TimestampSignatureStatus.
- GILTS internal research: R027/CPIE-017, R028/CPIE-018, R029/CPIE-019.


## Design correction — prevent timestamp commitment circularity

A naive construction that places the timestamp token digest in the signed archive manifest, then includes that archive signature in the digest to be timestamped, creates a circular dependency: the timestamp depends on the archive commitment; the commitment depends on the archive signature; and the archive signature would depend on the timestamp-token digest.

CPIE-020 MUST NOT use that construction. The timestamped object is a **core archive** created first using CPIE-018 with only the required core artifacts (evidence, issuer attestation and key-status history). Its signed manifest contains no timestamp-token or witness-bundle artifact. Those are detached attachments added after the core archive has been signed.

The commitment is defined as SHA-256 over a domain-separated, versioned preimage containing the canonical CPIE-018 core-manifest transcript and the exact core-archive signature bytes:

GILTS-CPIE-020-ARCHIVE-COMMITMENT-v1 || 0x00 || canonical_core_manifest_transcript || core_archive_signature

The timestamp token is generated only after this commitment exists. A detached witness attachment must independently authenticate the same commitment and identity/purpose scope. An outer package index may hash detached attachments for transport integrity, but it is not part of the timestamped core commitment. Under this profile, CPIE-020 rejects core archives containing CPIE-018 optional timestamp-token or witness-bundle roles.

This correction supersedes the earlier generic reference to an archive manifest that may itself contain optional timestamp and witness artifacts. The implementation now exposes `compute_core_archive_commitment` from `gilts_continuity.cpie018` and the package root. It first verifies the archive against the supplied archive-signer trust map, then requires exactly the three core roles and computes SHA-256 over the versioned domain separator, CPIE-018 canonical manifest transcript and exact archive signature bytes. The helper returns a 32-byte digest and rejects untrusted, modified or attachment-bearing archives. Dedicated unit tests were added; CI outcome is pending.


## Implementation update — CPIE-020 orchestration prototype

**Status:** full synthetic end-to-end composite path validated with a genuine OpenSSL RFC 3161 token, TSA chain, archived CRL, CPIE-021 witness quorum and CPIE-022 inclusion proof; 259-test repository CI passed.

The repository now contains `src/gilts_continuity/cpie020.py` and exports its public API from the package root. The implementation adds:

- Typed `CompositePolicy`, `ComponentResult` and `CompositeValidationReport` records.
- Strict JSON decoding with duplicate-member rejection for CPIE-016 issuer attestations and CPIE-017 key-status event histories archived as bytes.
- Canonical serializers so the typed records can be encoded into the CPIE-018 core archive and decoded without accepting caller-supplied typed objects that differ from archived bytes.
- Ordered verification: CPIE-018 archive integrity; CPIE-020 core commitment; CPIE-019 detached timestamp validation against that commitment; CPIE-016 issuer signature, scope and evidence-byte commitment; CPIE-017 historical key status at the accepted timestamp's generation time.
- Early termination when archive integrity or timestamp trust fails. Archive creation time and verifier wall-clock time are never substituted for trusted signing time.
- Conservative aggregate outcomes for invalid, incomplete, historically ambiguous, untrusted-time, policy-rejected and witness-unconfirmed states.

The attestation commitment is checked against SHA-256 of the exact archived evidence bytes. Issuer-key history is evaluated at RFC 3161 genTime only after the timestamp adapter reports success. A timestamp failure prevents key-history evaluation. The archive policy identifier must match the verifier policy.

### Witness and inclusion integration

The composite verifier now accepts detached CPIE-021 witness attestations and verifies their signatures against explicit witness keys, their publisher-signed checkpoint against the publisher trust registry, and their commitment, identity scope, purpose context, challenge and freshness against locally computed/expected values. It requires a same-checkpoint quorum and fails closed on duplicate witness identities, conflicting roots or checkpoint disagreement. CPIE-022 then verifies that the exact domain-separated CPIE-020 commitment leaf is included in that same authenticated tree head. No caller-supplied success boolean is accepted. A required quorum without a valid inclusion proof remains unconfirmed.

### Test evidence and limitations

The test suite now includes a full composite run with a genuine OpenSSL-generated RFC 3161 token over the exact precomputed CPIE-020 archive commitment, a locally issued TSA certificate chain, archived CRL, signed issuer attestation, historical issuer-key status, two independent synthetic witness keys, publisher-signed tree head and CPIE-022 Merkle inclusion proof. The full repository CI passed **259 tests in 8.857 seconds** on run https://github.com/Iamgetty/GILTS/actions/runs/47710299449. The earlier standalone CPIE-019 integration run also passed 260 tests, including a positive token and wrong-imprint rejection.

This is synthetic cryptographic interoperability evidence, not proof of real-world observation truth, human identity, provider independence or production readiness. The policy still supports exactly one archived issuer attestation. Multi-attestation aggregation, signed policy distribution, deterministic canonical report serialization, genuine public/commercial TSA interoperability, certificate rollover, long-term archival renewal and independent security review remain open.


## CPIE-021 integration update

The composite verifier now accepts detached CPIE-021 witness attestations and verifies them against the locally computed core commitment, expected purpose context, explicit identity scope, verifier challenge, verification time, publisher trust registry and witness trust registry. A required quorum is policy-configured. Missing or failed required witness evidence remains `witness_unconfirmed`; optional failed evidence is retained as `valid_with_optional_gaps`.

CPIE-021 v1 requires all counted witnesses to attest the same publisher-signed tree head. It refuses to order different tree sizes and reports same-size root conflicts. Its current statement is a signed association between the archive commitment and checkpoint, not a Merkle inclusion proof. That limitation is explicit and must be closed before claiming that the archive is present as a leaf in the transparency tree.

The integration tests use synthetic keys and a mocked CPIE-019 timestamp validator. A genuine TSA-signed token fixture remains mandatory.


## CPIE-022 inclusion-proof integration

CPIE-020 now supports a detached CPIE-022 archive inclusion proof. After the CPIE-021 witness quorum authenticates a publisher checkpoint, CPIE-020 verifies that the exact locally recomputed archive commitment appears as a domain-separated leaf in that same checkpoint. The default policy requires inclusion proof when witness verification is required. A quorum without inclusion does not produce a valid composite result.

This establishes membership only. It does not establish append-only extension from an earlier checkpoint; that remains the role of a Merkle consistency proof. The archive leaf encoding and proof format are specified in R032/CPIE-022.


## Full-chain experiment — genuine timestamp, witnesses and inclusion

The shared test fixture `tests/rfc3161_fixture.py` creates a local root CA, issues a TSA end-entity certificate with critical timeStamping EKU, generates a signed CRL, and obtains a genuine RFC 3161 CMS token from OpenSSL. The composite test uses OpenSSL's precomputed-digest query mode so the token binds the exact CPIE-020 commitment rather than a second hash of that commitment.

The composite verifier then checks the timestamp using its strict public entry point with explicit DER root and archived CRL, verifies the archived issuer attestation and key-status history at timestamp genTime, verifies the challenge-bound witness quorum and publisher checkpoint, and verifies CPIE-022 inclusion in the same checkpoint. The complete synthetic path returned `valid` in CI run 47710299449.


## CPIE-023 reconciliation update

The full composite test now supplies two witness statements over the same archive commitment but at different publisher-signed tree sizes. CPIE-023 verifies each witness and requires a valid RFC 9162 consistency proof from the smaller checkpoint to the larger target. CPIE-022 then verifies inclusion of the exact archive commitment against that reconciled target root. The test passed as part of the 266-test full repository CI run 47710631275.

CPIE-023 does not choose a larger checkpoint automatically. Same-size forks, missing proofs and non-extension are rejected. Without a consistency-proof map, CPIE-020 retains the stricter CPIE-021 same-checkpoint behavior.
