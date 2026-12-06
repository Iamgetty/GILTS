# GILTS Development Roadmap

## Phase 0 — Research baseline
- [x] Independent project charter and research register R001–R012.
- [x] Initial architecture and threat model.
- [x] R010 preliminary standards comparison.
- [x] R012 CPIE-002 research draft and protocol draft.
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
- [x] Dual-signed key rotation proof (CPIE-002 synthetic primitive).
- [x] Witness attestations, distinct-witness quorum checks and observed fork reporting.
- [x] CPIE-002 unit tests authored; CI result pending.
- [ ] Persist guard and witness state securely.
- [ ] Design and test lost-key recovery separately from ordinary rotation.
- [ ] Add authenticated witness gossip and split-view experiments.
- [ ] Benchmark witness verification and key rotation.

## Phase 2 — Formal protocol
- [x] CPIE-001 v0.1 draft.
- [x] CPIE-002 v0.1 draft.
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
- [ ] Define availability, deletion, correction and audit semantics.

## Release gate
No real-person or production deployment until legal basis, consent, threat model, cryptographic review, data governance, incident response and independent security assessment are approved.
