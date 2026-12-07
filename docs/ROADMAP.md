# GILTS Development Roadmap

## Phase 0 — Research baseline
- [x] Independent project charter and research register R001–R014.
- [x] Initial architecture and threat model.
- [x] R010 preliminary standards comparison.
- [x] R012 CPIE-002 research and protocol drafts.
- [x] R013 CPIE-003 recovery research and protocol drafts.
- [x] R014 CPIE-004 partial evidence reconstruction research and protocol drafts.
- [x] R015 CPIE-005 privacy-preserving continuity research and protocol drafts.
- [x] R016 CPIE-006 zero-knowledge predicate research and protocol draft.
- [x] R017 durable replay prevention and credential-status freshness research draft.
- [ ] Expand papers with primary-source literature and formal citations.
- [ ] Complete jurisdiction-aware patent landscape.

## Phase 1 — CPIE continuity prototype
- [x] Synthetic identity-state transition chain and Ed25519 verification.
- [x] SHA-256 record digest and previous-record linkage.
- [x] Tamper, broken-link, foreign-key and 10,000-transition tests.
- [x] Signed checkpoints and local stale/fork guard.
- [x] Dual-signed key rotation.
- [x] Witness attestations, distinct-witness quorum and observed fork reporting.
- [x] CPIE-002 implementation CI passed.
- [x] CPIE-003 threshold recovery implementation; 30 unit tests passed in GitHub Actions.
- [x] CPIE-004 signed evidence fragments, category quorums, missing-evidence reporting, dissent and conflict detection; 42-test CI passed.
- [x] CPIE-005 context-scoped references, salted claim commitments, selective openings and verifier-bound holder proofs; 57-test CI passed.
- [x] CPIE-006 backend-neutral predicate request contract plus synthetic AnonCreds v1 predicate proof generation, verification, false-predicate rejection and verifier-context challenge binding; CI passed 80 tests, including atomic in-memory nonce replay rejection.
- [x] Add file-backed SQLite nonce registry with cross-connection transactional consumption and restart persistence; rollback resistance explicitly not claimed.
- [x] CPIE-008 witnessed checkpoint verification: distinct trusted witness quorum, authenticated split-view detection, stale checkpoint rejection, same-size fork and verified-extension gate; repository CI passed 99 tests.
- [x] CPIE-009 RFC 9162-style Merkle tree hashing, consistency proof generation and verification; exhaustive synthetic size-pair tests added; CI passed on commit 3491a5f.
- [x] CPIE-010 proof-gated witnessed checkpoint advancement: actual Merkle consistency path verified before accepting witness-backed checkpoint advancement; 116-test CI passed.
- [x] CPIE-011 authenticated tree-head envelope: sign identity scope, tree size, Merkle root, timestamp and publisher key ID using a versioned, domain-separated transcript; composed with CPIE-010; 133-test CI passed.
- [ ] Persist checkpoint guard, recovery epoch, issuer revocation and witness state with independently anchored rollback-resistant semantics.
- [ ] Integrate AnonCreds revocation registries, status lists and non-revocation proofs; enforce authenticated status freshness.
- [ ] Define lost-key versus compromised-key adjudication.
- [x] Integrate CPIE-009 consistency verification into signed CPIE-008 checkpoint advancement through CPIE-010.
- [x] CPIE-013 authenticated cross-domain witness observations, fresh challenge binding, same-size split-view detection and Merkle-proof-gated history extension; full repository CI passed 154 tests in 12.161 seconds.
- [x] CPIE-014 causal evidence graph, independent domain signatures, partition-history union, missing-parent reporting, concurrent update preservation and same-domain fork detection; full repository CI passed 162 tests in 12.499 seconds.
- [x] CPIE-015 claim-level semantic conflict classification: signed assertions and authority-bound corrections; full repository CI passed 171 tests in 9.834 seconds.
- [ ] Formalize correction-policy versioning, correction chains/cycles, and selective evidence disclosure.
- [x] CPIE-016 purpose-scoped signed evidence attestations, issuer-scope checks, expiry and coverage/diversity reporting; full repository CI passed 184 tests in 7.912 seconds.
- [x] CPIE-017 signed issuer-key status history, provider-availability separation and historical key-status evaluation; full repository CI passed 195 tests in 11.067 seconds (run 47697331841).
- [x] CPIE-018 portable evidence archive manifest, required historical trust artifacts and offline package-integrity verifier; full repository CI passed 205 tests in 13.493 seconds (run 47697690557).
- [x] CPIE-019 RFC 3161 CMS/TSTInfo validation adapter implemented with explicit trust roots, archived CRL, offline fetching disabled and SHA-256-only profile; genuine OpenSSL token, TSA chain and CRL validation passed in 260-test CI run 47710050916.
- [x] CPIE-020 composite offline evidence validation (R030): full synthetic end-to-end path verifies genuine RFC 3161 token over exact precomputed archive commitment, archived CRL, issuer attestation, historical key state, CPIE-021 witness quorum and CPIE-022 inclusion proof; 259-test CI passed in 8.857 seconds (run 47710299449).
- [x] CPIE-021 challenge-bound archive witness attestations (R031): binds CPIE-020 commitment, identity/purpose scope, challenge and publisher-signed checkpoint; full-chain verification now also includes CPIE-023 reconciliation (run 47710631275).
- [x] CPIE-022 archive commitment inclusion proofs (R032): domain-separated commitment leaf and RFC 9162 inclusion verifier; integrated into CPIE-020 and exercised against the CPIE-023 reconciled target in the 266-test CI run 47710631275.
- [x] CPIE-023 witness checkpoint reconciliation (R033): verifies multi-size witness observations only after every smaller checkpoint is proven a prefix of the unique largest; same-size forks and missing/invalid proofs fail closed; integrated into CPIE-020; 266-test repository CI passed in 11.045 seconds (run 47710631275).
- [ ] Validate credential status and witness proofs inside archive packages, including CPIE-021 inclusion-proof profile.\n- [ ] Independently audit witness trust profiles, beneficial ownership and shared control; prototype diversity labels are governance assertions only.
- [x] CPIE-024 declared witness-diversity assessment across organisation, administration, infrastructure and jurisdiction, with fail-closed missing profiles and explicit residual eclipse risk; full repository CI passed 272 tests in 9.849 seconds (run 47711729010).\n- [x] CPIE-025 challenge-bound signed network-path observations, freshness/checkpoint binding, duplicate observer rejection, ingress/path diversity and shared-dependency reporting; full repository CI passed 280 tests in 10.588 seconds (run 47712112186).
- [x] CPIE-026 signed observation schedules and source receipts; classifies waiting, missing, no-event assertion, unavailable source, duplicate and late receipts; 11 synthetic tests; full repository CI passed 291 tests in 14.269 seconds (run 47712768654).\n- [ ] Add independently sourced route measurements, independent peer discovery, anti-eclipse transport and larger partition-healing simulations.
- [x] CPIE-012 external witness-floor prototype and challenge-bound quorum comparison; 146-test CI passed. Production rollback resistance still requires independently protected witness state and recovery.
- [ ] Benchmark rotation, recovery and evidence reconstruction.

## Phase 2 — Formal protocol
- [x] CPIE-001 v0.1 draft.
- [x] CPIE-002 v0.1 draft.
- [x] CPIE-003 v0.1 draft.
- [x] CPIE-004 v0.1 draft.
- [ ] Formal state machine and threat analysis.
- [ ] Credential issuance, revocation and recovery policy.
- [ ] Privacy analysis of pseudonym and witness correlation.
- [ ] Independent cryptographic review.

## Phase 3 — Synthetic evidence domains
- [ ] Biological-lab attestation simulator.
- [ ] Location evidence simulator with uncertainty and gaps.
- [ ] Communication event simulator.
- [ ] Device interaction evidence simulator.
- [ ] Evidence graph and contradiction handling.

## Phase 4 — Distributed reconstruction
- [ ] Compare centralized, federated and distributed custody.
- [ ] Evaluate threshold cryptography, secret sharing and zero-knowledge proofs.
- [x] Integrate and evaluate AnonCreds v1 in a synthetic research experiment; production suitability and supply-chain review remain open.
- [ ] Compare CPIE-005 with SD-JWT (RFC 9901), OpenID Connect pairwise identifiers and W3C BBS proofs.
- [ ] Evaluate alternative predicate-proof backends and AnonCreds v2 maturity.
- [ ] Define availability, deletion, correction and audit semantics.

## Release gate
No real-person or production deployment until legal basis, consent, threat model, cryptographic review, data governance, incident response and independent security assessment are approved.
