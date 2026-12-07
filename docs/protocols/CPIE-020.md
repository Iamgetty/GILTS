# CPIE-020 — Composite Offline Evidence Validation

**Status:** Composite orchestration implemented; CPIE-021 witness verification integrated; genuine TSA fixture pending  
**Research paper:** R030  
**Protocol version:** 0.1-draft

## 1. Purpose

CPIE-020 composes independent GILTS verifiers into one offline report. It MUST preserve component outcomes and MUST NOT equate cryptographic validity with real-world evidence truth.

## 2. Inputs

- CPIE-018 EvidenceArchive.
- Trusted archive-signer key registry.
- CPIE-019 timestamp validation inputs: explicit TSA trust roots, validation time and archived revocation material.
- CPIE-017 issuer-key status events and registry verification keys.
- Optional independently verified witness decision.
- Versioned policy specifying mandatory layers, trust registries, algorithms, freshness and scope.

Missing mandatory input MUST produce incomplete, untrusted_time or witness_unconfirmed as appropriate, not success.

## 3. Archive commitment

The archive commitment MUST be deterministic, domain-separated and versioned. It MUST bind the canonical archive manifest transcript and archive signature. Artifact bytes are bound through manifest artifact digests. The timestamp token MUST NOT be included in its own commitment.

The expected RFC 3161 message imprint MUST be calculated locally from this commitment using the digest algorithm declared by the timestamp token, subject to algorithm policy. A token for a different archive commitment MUST fail.

## 4. Validation order

1. Verify archive manifest signature, format, required roles and artifact digests.
2. Compute archive commitment.
3. Validate RFC 3161 token against that commitment with explicit TSA roots and local revocation evidence; network fetching MUST remain disabled.
4. Obtain signing time only from accepted timestamp validation.
5. Verify issuer-key status history at that signing time.
6. Verify optional/required witness material independently and compare its commitment, identity scope and policy scope.
7. Generate a deterministic component report and aggregate status.

A later stage MUST NOT convert a failed earlier stage into success.

## 5. Aggregate statuses

valid, invalid, incomplete, historically_ambiguous, untrusted_time, witness_unconfirmed, policy_rejected, valid_with_optional_gaps.

The report MUST include each component status, verified commitment, policy identifier, validation time, warnings, missing roles and rejected artifacts. It MUST retain native component results.

## 6. Security requirements

- Explicit trust anchors for every signer domain.
- No implicit operating-system trust fallback.
- No online fetching during offline validation.
- Hard-fail revocation when policy requires revocation evidence.
- Identity, purpose, issuer, TSA and witness scope checks.
- Domain-separated canonical transcripts.
- Strict format and policy version handling.
- No automatic majority winner for contradictory witness histories.
- No claim that signature, timestamp or witness quorum proves observation truth.

## 7. Determinism

Identical archive bytes, trust inputs, policy and validation time SHOULD produce byte-for-byte equivalent normalized reports. Nondeterministic diagnostics MUST be excluded from the canonical report transcript.

## 8. Test requirements

Tests MUST cover all component success and failure states, wrong archive imprint, timestamp absence, key compromise chronology, missing historical records, witness mismatch, policy downgrade, offline operation and deterministic report generation. At least one genuine TSA-signed token fixture MUST verify CMS signature, TSA certificate path, timestamping EKU, imprint and archived revocation material before the protocol can be considered end-to-end validated.

## 9. Non-goals

CPIE-020 does not determine evidence truth, human identity, DNA match, device ownership, location truth, telecom event truth, legal admissibility or global consensus. It does not create production-grade rollback resistance or independent trust governance.

## 10. Implementation status

Core commitment primitive implemented as `compute_core_archive_commitment` in CPIE-018 and exported from the package root. It verifies the archive, requires exactly the three core roles, and hashes the domain separator, canonical manifest transcript and exact signature bytes. Dedicated tests added. Composite orchestration, component report, composite tests and genuine TSA fixture remain pending.


## Design correction — detached attachments and no digest cycle

The CPIE-020 core archive MUST be created and signed before a timestamp token is requested. It MUST contain only the required CPIE-018 core roles: evidence, issuer_attestation and key_status_history. The CPIE-018 optional timestamp_token and witness_bundle roles MUST be absent from the core archive under this profile.

The commitment MUST bind the canonical core-manifest transcript and exact core-archive signature bytes using the domain separator GILTS-CPIE-020-ARCHIVE-COMMITMENT-v1 followed by a zero byte. The timestamp token is detached and generated only after the commitment exists. This prevents the token digest from changing the manifest signature that is itself being timestamped.

Detached witness evidence MUST independently authenticate the same commitment and identity/purpose scope. An outer package index may hash attachments for transport integrity, but MUST NOT be included in the core commitment. This section supersedes any interpretation that the timestamp token can be an artifact inside the signed core manifest.


## 11. Implemented prototype behavior

The current Python API is `validate_composite_evidence` in `gilts_continuity.cpie020`. Its public policy/report records are `CompositePolicy`, `ComponentResult` and `CompositeValidationReport`. Canonical JSON helpers encode/decode the archived CPIE-016 attestation and CPIE-017 key-status history. Decoders reject duplicate JSON members, missing/extra schema fields and incorrect primitive types.

The current implementation validates archive integrity before computing the core commitment, validates the detached timestamp against that commitment, then verifies the archived issuer attestation against SHA-256 of the exact evidence bytes and evaluates key history at the accepted timestamp generation time. Missing or rejected timestamps prevent issuer-key evaluation. The archive policy ID must equal the verifier policy ID.

CPIE-021 witness verification and CPIE-022 archive inclusion verification are integrated. The API does not accept a caller-provided witness-success flag. Required witness policy requires a verified same-checkpoint witness quorum and, by default, a valid inclusion proof for the exact locally computed archive commitment. Missing or invalid witness/inclusion evidence remains `witness_unconfirmed`.

The full-chain test uses a genuine OpenSSL-generated RFC 3161 token over the exact precomputed CPIE-020 commitment, a locally issued TSA certificate chain and archived CRL. It then verifies the issuer attestation, historical key status, CPIE-021 witness quorum and CPIE-022 inclusion proof. Full repository CI passed 259 tests in 8.857 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710299449).


## 12. CPIE-021 witness integration

CPIE-020 now accepts detached CPIE-021 witness attestations and explicit witness/publisher trust registries, identity scope, fresh challenge and verification time. The policy field `required_witness_quorum` defines the distinct-key threshold. Required witness verification fails closed if any of these inputs are missing or if CPIE-021 does not establish the quorum.

The verifier compares the witness-attested archive commitment to the locally recomputed CPIE-020 commitment. It also checks purpose context against the expected composite context. Optional witness evidence that cannot be verified yields `valid_with_optional_gaps`; a required failed quorum yields `witness_unconfirmed`.

CPIE-021 v1 requires the same publisher-authenticated tree head when no CPIE-023 consistency-proof map is supplied. CPIE-023 optionally reconciles different sizes only when every smaller checkpoint is proven to be a prefix of the unique largest witnessed checkpoint. Same-size conflicting roots remain a hard fork. CPIE-021 v1 is an attestation binding, not a Merkle inclusion proof: it does not prove that the archive commitment is a leaf in the publisher's tree.

The old CPIE-018 optional `witness_bundle` artifact is not used by the CPIE-020 core profile. Witness statements are detached inputs. The composite verifier does not accept a caller-provided witness-success boolean.


## 13. CPIE-022 archive inclusion requirement

CPIE-020 now accepts a detached `ArchiveInclusionProof`. When a witness attestation quorum succeeds, the composite verifier compares the proof's commitment, tree size and root with the locally recomputed core archive commitment and the checkpoint authenticated by CPIE-021. Under the default policy, a required witness layer also requires this inclusion proof. A missing or mismatched proof prevents a required-witness result from becoming `valid`.

CPIE-022 uses the domain-separated leaf encoding `GILTS-CPIE-022-ARCHIVE-COMMITMENT-LEAF-v1 || 0x00 || commitment_sha256_bytes` and the RFC 9162 inclusion verifier. Inclusion proves membership in one tree; it does not prove consistency with a prior tree head or truth of the underlying observation. The publisher checkpoint must still be authenticated by CPIE-021.


## 14. Full-chain validation result

A synthetic end-to-end test now exercises the strict public CPIE-019 path rather than mocking it. OpenSSL creates a local root CA, issues a TSA certificate with critical timeStamping EKU, generates a CRL and signs a genuine RFC 3161 token over the exact CPIE-020 precomputed SHA-256 commitment. The verifier receives the DER root and archived DER CRL; online fetching remains disabled and revocation information remains mandatory.

The same test verifies the archived issuer attestation and historical key state, then a two-witness CPIE-021 quorum and CPIE-022 inclusion proof against the same publisher-signed checkpoint. Full repository CI passed **259 tests in 8.857 seconds** (run https://github.com/Iamgetty/GILTS/actions/runs/47710299449).

The fixture's CA and keys are synthetic and generated for tests only. This does not establish public TSA accreditation, broad vendor interoperability, long-term archival renewal, real evidence truth or production readiness.


## 15. CPIE-023 witness checkpoint reconciliation

CPIE-020 accepts an optional mapping named witness_consistency_proofs, keyed by the exact old size/root and new size/root tuple. When this mapping is supplied, the verifier uses CPIE-023 to validate each individual witness statement and reconcile different checkpoint sizes. It does not treat a larger size as a winner by itself. Every smaller checkpoint must have a valid RFC 9162 consistency proof to the unique largest witnessed checkpoint. Same-size root conflicts, missing proofs and invalid proofs fail closed.

CPIE-022 inclusion verification then checks the exact archive commitment against the reconciled target size/root. The full-chain test exercises one witness at tree size 2 and another at tree size 3, a valid consistency proof, a genuine RFC 3161 token with archived CRL and a CPIE-022 inclusion proof against the target checkpoint.

Full repository CI passed 266 tests in 11.045 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710631275).
