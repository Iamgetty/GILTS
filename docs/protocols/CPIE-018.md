# CPIE-018 — Portable Evidence Preservation Bundle

**Version:** 0.1  
**Status:** synthetic prototype; not production-ready

## Purpose
Preserve evidence and trust artifacts so a verifier need not contact the original provider merely to check package integrity.

## Required artifacts
- evidence: original or minimized evidence bytes
- issuer_attestation: issuer's signed statement
- key_status_history: historical issuer-key status material

## Optional artifacts
- timestamp_token: legacy optional CPIE-018 role; CPIE-020 core profile prohibits embedding it
- witness_bundle: legacy optional CPIE-018 role; CPIE-020 core profile prohibits embedding it

## Signed manifest
Version 1 binds protocol ID, archive ID, evidence ID, policy ID, assembly time, sorted artifact-role/SHA-256 pairs and archive signer key ID. Ed25519 signs a canonical JSON transcript.

## Verification
1. Reject unsupported protocol/version.
2. Resolve archive signer from locally provisioned trust.
3. Verify manifest signature.
4. Require all mandatory roles.
5. Reject duplicate or unknown roles.
6. Recompute each artifact digest and compare to the signed manifest.
7. Return explicit package-integrity status.

## CPIE-020 core archive commitment

    compute_core_archive_commitment(archive, trusted_archive_keys) -> bytes

The helper first requires archive_integrity_verified, then requires exactly the three mandatory roles and no optional attachments. It returns SHA-256 over the versioned CPIE-020 domain separator, canonical CPIE-018 manifest transcript and exact archive signature bytes. The timestamp token and witness material are detached and must be independently bound to this commitment. This avoids a circular dependency between timestamp token, manifest digest and archive signature.

## Outcomes
archive_integrity_verified; unsupported_archive_format; untrusted_archive_signer; invalid_archive_signature; missing_required_artifacts; artifact_integrity_failure.

## Security semantics
Success means only that a locally trusted archive key signed the manifest and present artifacts match it. It does not validate the issuer attestation, timestamp token, witness package or evidence truth. Archive signer is not the evidence issuer by default. created_at is not trusted time.

## Limitations
No RFC 3161/CMS parser, X.509 validation, credential-status evaluator, TUF validator, Merkle proof verifier, online witness check, encrypted payload, trusted clock, rollback-resistant local state or legal-admissibility assessment. Synthetic data only.
