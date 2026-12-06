# CPIE-007 — Persistent Replay State, Credential Status and Evidence Freshness

**Status:** Research protocol draft. SQLite-backed nonce persistence is implemented as a prototype; rollback resistance, credential revocation integration and independent service operation are not implemented.

## 1. Objective

Extend CPIE-006 beyond process-local replay prevention. A verifier must be able to consume a challenge once across process restarts and concurrent verifier instances, while separately evaluating issuer trust, credential revocation/status and evidence freshness.

## 2. Security questions kept separate

A successful proof verification does not by itself establish all of the following:

1. The credential is currently unrevoked.
2. The status information used is recent enough for the verifier's policy.
3. The request nonce has not already been consumed.
4. The issuer is trusted for this credential type.
5. The issuer's original claim was factually correct or the credential holder is a particular real-world person.

CPIE-007 treats these as distinct policy checks. Missing, stale, unavailable or ambiguous status evidence must fail closed when the verifier requires current status.

## 3. Roles

- Issuer: issues credentials and publishes status/revocation updates.
- Holder: maintains credential and any backend-required witness/status material.
- Verifier: creates a fresh request, verifies the proof and consumes the nonce.
- Status resolver: obtains issuer trust and credential status material from an authenticated source.
- Durable nonce store: atomically records consumed verifier-scoped challenges.
- Monotonic anchor: an independently protected source used to detect restoration of older local state.

## 4. CPIE-007A — Durable nonce registry

The prototype `SQLiteNonceRegistry` stores a domain-separated digest of (verifier ID, nonce) with the request expiry. It uses SQLite's `BEGIN IMMEDIATE` transaction and a primary-key uniqueness constraint so separate connections/processes cannot both consume the same key successfully. Expired rows are pruned during consumption; an explicit prune operation is also available.

The registry rejects in-memory SQLite databases because they do not provide the intended cross-restart persistence.

### Required invariants

- The nonce is at least 32 random bytes, as required by CPIE-006.
- The verifier identifier is part of the nonce key's domain-separated input.
- A nonce is consumed only while the request validity window is open.
- One successful insertion is the only accepted consumption for a given verifier/nonce key until expiry.
- The operation is transactional across concurrent database connections.
- Expired entries may be deleted because the corresponding request is no longer valid.

### Explicit limitation: database rollback

SQLite persistence is not rollback resistance. An attacker or operator who restores an older database snapshot may remove a consumed-nonce row and make a replay possible. Filesystem durability and SQL transactions do not prove that the database is the newest authentic state.

A production design needs a separate trust anchor, such as a hardware-protected monotonic counter, remote append-only witness service, independently held checkpoint, or a quorum of external witnesses. The exact anchor and failure model remain research questions. Do not label the current SQLite implementation rollback-resistant.

## 5. CPIE-007B — Credential status and revocation

AnonCreds defines revocation registry definitions, revocation status lists and zero-knowledge non-revocation proofs. GILTS should use a reviewed implementation of those primitives rather than implement accumulator mathematics itself.

The verifier policy must bind the proof to an authenticated status snapshot and enforce a maximum status age. It must also validate issuer trust, registry-definition authenticity, status-list provenance and the backend's non-revocation proof. A credential that has expired, is revoked, or cannot be checked within the policy's freshness window must not be accepted as currently valid.

The status resolver must not leak a holder-specific revocation identifier to the verifier. AnonCreds documentation warns that a credential revocation identifier is linkable and must not be shared with verifiers.

No revocation proof or status-list adapter is implemented in this milestone.

## 6. Freshness and time

Freshness policy must define:
- the trusted time source and clock-skew allowance;
- request `issued_at` and `expires_at` validation;
- maximum age of the revocation/status snapshot;
- maximum age of witness/checkpoint observations;
- behavior during resolver outage or conflicting status views.

Wall-clock timestamps alone do not prevent rollback. A timestamp is only as trustworthy as the clock and signed provenance behind it.

## 7. Prototype implementation

- `src/gilts_continuity/sqlite_nonce_registry.py`: durable SQLite-backed nonce consumption.
- `tests/test_cpie007_sqlite_nonce.py`: persistence, independent registry instances, verifier scoping, expiry, pruning, concurrent access and in-memory database rejection.
- Existing `NonceRegistry` remains available as a lightweight process-local implementation.
- Both implementations reuse the CPIE-006 domain-separated nonce key.
- The SQLite implementation is a research prototype, not a production recommendation.

## 8. Acceptance criteria

- [x] nonce consumption survives recreation of the registry object;
- [x] separate registry instances share consumption state;
- [x] same verifier/nonce cannot be consumed twice;
- [x] same nonce under a different verifier is a separate namespace;
- [x] expired requests are rejected and expired records can be pruned;
- [x] concurrent connections accept one consumption only;
- [ ] multi-process test on supported operating systems;
- [ ] crash/fault-injection tests around transaction boundaries;
- [ ] authenticated monotonic anchor and database-rollback detection;
- [ ] AnonCreds revocable credential issuance and non-revocation proof integration;
- [ ] status-list authenticity and maximum-age enforcement tests;
- [ ] stale, revoked, missing and conflicting status fail-closed tests;
- [ ] tampered proof tests and independent issuer/holder/verifier processes;
- [ ] supply-chain review and independent cryptographic review.

## 9. Threats and limitations

- A local database administrator or attacker able to restore a prior snapshot can roll back nonce state.
- A compromised verifier process can bypass policy before calling the registry.
- Multiple hosts need a shared transactional store or coordinated nonce service; copying SQLite files between hosts is not a distributed consistency protocol.
- Clock manipulation can affect expiry and pruning unless time is trusted.
- Revocation status can be unavailable or stale; a valid predicate proof does not itself establish non-revocation.
- A non-revocation proof establishes status relative to a specific authenticated registry state, not the truth of the issuer's original claim.
- No real DNA, location, telecom, touch or participant data is used.

## 10. Next experiments

1. Run process-level concurrency and crash tests against a file-backed registry.
2. Design a rollback-detection envelope with externally witnessed monotonic checkpoints.
3. Prototype AnonCreds revocable synthetic credentials using the supported native library API.
4. Verify proof acceptance and rejection against current, revoked, expired and stale status snapshots.
5. Compare operational and privacy trade-offs of AnonCreds revocation with other credential status approaches.
