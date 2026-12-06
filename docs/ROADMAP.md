# GILTS Development Roadmap

## Phase 0 — Research baseline
- [x] Independent project charter and research register R001–R011.
- [x] Initial architecture and threat model.
- [x] R010 preliminary standards comparison.
- [ ] Expand all papers with primary-source literature and formal citations.
- [ ] Complete jurisdiction-aware patent landscape.

## Phase 1 — CPIE continuity prototype
- [x] Synthetic identity-state transition chain.
- [x] Ed25519 signing and independent trusted-public-key verification.
- [x] SHA-256 record digest and previous-record linkage.
- [x] Tamper, broken-link and foreign-key tests.
- [x] 10,000-transition test case and benchmark script.
- [x] Signed checkpoint with stale-prefix and same-size fork checks in a local guard.
- [x] Require caller-verified extension before advancing a checkpoint.
- [x] GitHub Actions test job passed after checkpoint additions (15 unit tests, including 10,000-transition verification).
- [ ] Persist guard state securely and add multi-verifier witness comparison.
- [ ] Add recovery and key rotation protocol.

## Phase 2 — Formal protocol
- [x] CPIE-001 v0.1 draft.
- [ ] Formal state machine and threat analysis.
- [ ] Credential issuance, rotation, revocation and recovery.
- [ ] Privacy analysis of pseudonym correlation.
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
- [ ] Define availability, deletion, correction and audit semantics.

## Release gate
No real-person or production deployment until legal basis, consent, threat model, cryptographic review, data governance, incident response and independent security assessment are approved.
