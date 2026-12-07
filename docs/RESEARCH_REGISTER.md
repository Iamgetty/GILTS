# GILTS Research Register

This register is the canonical index for R001–R037. Conversation-derived drafts are not peer-reviewed, independently validated or publication-ready.

| ID | Working title | Status |
|---|---|---|
| R001 | Rethinking Identity, Existence, Communication and Location | Baseline reconstructed; literature review pending |
| R002 | Biological Identity Anchor and DNA Evidence Boundaries | Preliminary baseline; source review pending |
| R003 | Touch Attribution and Device Interaction Evidence | Preliminary baseline; source review pending |
| R004 | Dynamic Binary Identity | Conceptual draft; validation pending |
| R005 | Identity Without Installation and Persistent Identity Address | Conceptual draft; feasibility review pending |
| R006 | Information Without Conventional Storage | Conceptual draft; formal model pending |
| R007 | Identity Without a Permanent Identifier | Conversation draft; expanded manuscript pending |
| R008 | Identity as a Relationship, Not an Object | Conversation draft; expanded manuscript pending |
| R009 | Identity Reconstruction Without a Central Identity Record | Proposed research; not completed |
| R010 | Continuity Proof Protocol and Existing Standards | Initial source-backed research note |
| R011 | Checkpoint Freshness, Rollback and Fork Detection | Prototype design note; distributed analysis pending |
| R012 | Identity Continuity Across Independent Systems | CPIE-002 draft; synthetic primitives; CI passed |
| R013 | Identity Recovery Without the Original Private Key | CPIE-003 draft; synthetic threshold-recovery primitives; 30-test CI passed |
| R014 | Reconstruction from Partial Authenticated Evidence | CPIE-004 draft; synthetic evidence-reconstruction engine; 42-test CI passed |
| R015 | Privacy-Preserving Identity Continuity and Selective Disclosure | CPIE-005 draft; selective-claim and contextual-reference prototype; 57-test CI passed |
| R016 | Zero-Knowledge Predicate Proofs for Privacy-Preserving Identity | Research draft; synthetic AnonCreds v1 predicate proof integration; 80-test CI milestone; production review pending |
| R017 | Durable Replay Prevention and Credential Status Freshness | Research/protocol draft; SQLite persistence prototype; 88-test CI milestone; rollback resistance and revocation integration not implemented |
| R018 | Independent Trust Anchoring and Rollback Detection | CPIE-008 protocol and witnessed-checkpoint prototype; 99-test repository CI passed; no consensus or rollback-resistant verifier storage |
| R019 | Merkle-Based Continuity Reconstruction | CPIE-009 RFC 9162-style consistency proof implementation; CI passed on commit 3491a5f |
| R020 | Cryptographically Verified Checkpoint Advancement | CPIE-010 proof-gated CPIE-008/CPIE-009 integration; 116-test repository CI passed |
| R021 | Authenticated Tree-Head Envelopes and Deterministic Signature Transcripts | CPIE-011 signed tree-head envelope composed with CPIE-010; 133-test repository CI passed |
| R022 | Rollback-Resistant Verifier State Through Independent Witness Floors | CPIE-012 SQLite-backed synthetic witness floors, challenge-bound receipts and quorum rollback detection; 146-test repository CI passed; adversarial quorum rollback limitation demonstrated |
| R023 | Cross-Domain Witness Gossip and Split-View Reconciliation | CPIE-013 authenticated peer observations, challenge binding and conservative Merkle reconciliation; full repository CI passed 154 tests in 12.161 seconds; synthetic only |
| R024 | Causal Identity Evidence Graphs Across Network Partitions | CPIE-014 signed event DAG, partition union, missing-parent and fork reporting; full repository CI passed 162 tests in 12.499 seconds; synthetic only |
| R025 | Semantic Conflict Classification Without Automatic Winners | CPIE-015 signed claim assertions, policy-authorized supersession and conservative conflict classification; full repository CI passed 171 tests in 9.834 seconds; synthetic only |
| R026 | Independent Evidence Domains and Privacy-Minimizing Identity Linkage | CPIE-016 purpose-scoped signed evidence attestations, issuer-scope checks and synthetic evidence coverage; full repository CI passed 184 tests in 7.912 seconds; synthetic only |
| R027 | Evidence Survival Beyond the Lifetime of Its Original Source | CPIE-017 signed key-status history and historical evaluation prototype; full repository CI passed 195 tests in 11.067 seconds; synthetic only |
| R028 | Portable Evidence Preservation and Offline Verification | CPIE-018 signed archive manifest and artifact-integrity verifier; full repository CI passed 205 tests in 13.493 seconds; synthetic only |
| R029 | RFC 3161 Timestamp Token Validation for Portable Evidence | CPIE-019 SHA-256-only imprint profile; genuine OpenSSL CMS TimeStampToken, TSA chain and archived CRL validated through strict public API; 260-test repository CI passed (run 47710050916); synthetic CA only |
| R030 | Composite Offline Validation of Portable Identity Evidence | CPIE-020 full-chain test validates genuine OpenSSL RFC 3161 token over exact precomputed archive commitment, TSA chain, archived CRL, issuer attestation, historical key status, CPIE-021 witness quorum and CPIE-022 inclusion; 259-test repository CI passed in 8.857 seconds (run 47710299449); synthetic only |
| R032 | Verifiable Inclusion of Portable Evidence Commitments in Transparency Trees | CPIE-022 domain-separated archive commitment leaf and RFC 9162 inclusion verifier integrated into CPIE-020; included in 266-test multi-size witness reconciliation full-chain CI run 47710631275; synthetic only |
| R033 | Reconciliation of Asynchronous Witness Checkpoints Using Merkle Consistency Proofs | CPIE-023 verifies distinct witness heads at different sizes only when every smaller checkpoint is proven a prefix of the unique largest; integrated into CPIE-020; 266-test repository CI passed in 11.045 seconds (run 47710631275); synthetic only |
| R034 | Independent Witness Trust and Anti-Eclipse Verification | CPIE-024 policy-based declared diversity across organisation, administration, infrastructure and jurisdiction; synthetic implementation and six tests; full repository CI passed 272 tests in 9.849 seconds (run 47711729010); does not prove independence or prevent eclipse |\n| R035 | Independent Network Observation and Eclipse Detection | CPIE-025 challenge-bound Ed25519 path observations and declared ingress/path overlap policy; eight synthetic tests; 280-test full repository CI passed in 10.588 seconds (run 47712112186); path claims are not independently measured and cannot prove eclipse freedom |
| R031 | Cryptographically Bound Witness Evidence for Composite Identity Archives | CPIE-021 challenge-bound witness attestation and same-checkpoint quorum integrated into CPIE-020; full-chain genuine-timestamp, CPIE-022 inclusion and CPIE-023 consistency reconciliation passed in 266-test repository CI run 47710631275; synthetic only |

| R036 | Adversarial Network Visibility and Evidence Completeness | CPIE-026 signed observation schedules and challenge-bound source receipts; distinguishes awaiting/missing evidence, source-reported no-event, source-unavailable and late receipts; 11 synthetic tests; full repository CI passed 291 tests in 14.269 seconds on latest documented branch head (run 47712768654); synthetic only |

| R037 | Independent Schedule Verification and Coordinator Equivocation Detection | CPIE-027 signed schedule envelopes, version/predecessor commitments and challenge-bound witness receipts; 15 synthetic tests; full repository CI passed 306 tests in 13.013 seconds (run 47836630887) |

## Required paper structure
Abstract; research question; definitions; related work; hypotheses; assumptions; proposed model; methodology; experiment design; security/privacy analysis; limitations; measured results; discussion; conclusion; open questions; references.

## Provenance and quality rules
- Mark conversation-derived material as such until independently researched.
- Cite primary research, standards, patents and official documentation.
- Distinguish published patent applications, granted claims, legal status and demonstrated implementation.
- Record search date, jurisdiction, query and scope for patent work.
- Never report simulations as field results.
- Preserve negative results and unresolved questions.
