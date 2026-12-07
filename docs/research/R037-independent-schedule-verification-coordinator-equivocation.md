# R037 — Independent Schedule Verification and Coordinator Equivocation Detection

**Protocol:** CPIE-027  
**Status:** Synthetic prototype; no live witness network.

## Abstract
A signed observation schedule authenticates what one coordinator said to one verifier, but does not prove that the coordinator gave the same schedule to every verifier. R037 studies conflicting source lists and schedule versions. CPIE-027 wraps a CPIE-026 schedule in a versioned coordinator-signed envelope, computes a stable commitment to its contents, and collects challenge-bound witness receipts. It detects conflicting schedule commitments for the same schedule ID/version when both appear in supplied evidence.

## Research question
Can independently administered witnesses expose a coordinator that issues different expected-source lists or conflicting schedule contents under the same schedule ID and version?

## Related work
Certificate Transparency provides append-only Merkle logs and consistency proofs (RFC 9162), while gossip helps expose split views between clients. The Update Framework specifies signed metadata versioning and rollback/freeze defenses. CPIE-027 reuses these ideas; it does not invent append-only logs, signatures, quorum systems or consensus. References: RFC 9162, https://www.rfc-editor.org/rfc/rfc9162.html; The Update Framework specification, https://theupdateframework.github.io/specification/latest/.

## Model
A schedule commitment is SHA-256 over a domain-separated canonical transcript of the complete CPIE-026 schedule body, including its expected source set, challenge, window and deadline. A coordinator envelope binds schedule ID, coordinator ID, version, predecessor commitment, issue time and schedule commitment. Witness receipts bind the exact schedule ID/version/commitment, an independent verifier challenge, coordinator ID, observation time and witness identity.

The verifier validates coordinator and witness signatures, schedule scope, freshness, witness uniqueness and governance-declared organization/infrastructure diversity. It groups valid envelopes by schedule ID/version. More than one distinct schedule commitment at a version is coordinator equivocation; no schedule is automatically preferred. Successor versions must reference the immediately preceding observed version's commitment when that predecessor is present. A supplied highest version must have fresh matching witness coverage. The verifier distinguishes no receipts for the latest version from supplied-but-invalid receipts, and rejects missing predecessor versions and witness receipts timestamped before envelope issuance.

## Hypotheses
1. Independent witness receipts make schedule publication externally observable.
2. Same-version conflicting source lists become detectable when conflicting envelopes are collected.
3. Explicit predecessor commitments expose observed version-history forks.
4. A consistent witness quorum cannot prove that undisclosed schedules do not exist.

## Threat model
Coordinator may equivocate, omit sources, replay old schedules or present stale versions. Witnesses may be stale, duplicated, compromised or administratively concentrated. The verifier may receive only an eclipsed subset of witness reports. Key enrollment, challenge delivery, clock and declared governance profiles remain trust assumptions.

## Implementation and synthetic experiment
- src/gilts_continuity/cpie027.py
- tests/test_cpie027.py
- docs/protocols/CPIE-027.md

Fifteen deterministic tests cover consistent publication, same-version different source lists, signature variation with same content, predecessor mismatch, valid extension, latest-version witness coverage, challenge replay, duplicate witness identity, receipt tampering, profile mismatch, organization concentration, invalid envelope and empty evidence.

## Results
The prototype detects a coordinator-signed same-version schedule fork if both variants are presented. It validates a version chain only across versions actually supplied. It requires a fresh witness quorum for the highest supplied version. The full repository suite passed 306 tests in 13.013 seconds, including 15 CPIE-027 tests (GitHub Actions run 47836630887). Results are synthetic unit tests, not an experiment with independent organizations or a deployed transparency service.

## Limitations
- A coordinator can issue a conflicting schedule that never reaches this verifier; absence of a detected fork is not proof no fork exists.
- Witness organization and infrastructure labels are governance declarations, not independently verified facts.
- Distinct witness IDs do not prove independent control, hardware or network paths.
- Challenge delivery, clock accuracy, witness discovery, anti-eclipse and quorum trust are external assumptions.
- No persistent append-only schedule log, Merkle inclusion/consistency proof, gossip transport, consensus or automated conflict resolution.
- A signed schedule does not prove the expected source set is complete or source reports truthful.

## Conclusion
CPIE-027 makes coordinator equivocation detectable from conflicting witnessed schedule evidence and refuses to choose a winner. It cannot prove global schedule uniqueness or completeness. A production design would need durable append-only publication, independent gossip and anti-eclipse analysis.

## Open questions
1. Should schedule commitments be integrated into CPIE-022/023 transparency trees?
2. Can verifiers exchange schedule-head observations through CPIE-013 gossip?
3. How can witness profiles be independently audited?
4. What policy applies when an authorized emergency schedule supersedes a fork?
5. How can challenge issuance and receipt deadlines be anchored in trusted time?

## References
- RFC 9162, Certificate Transparency Version 2.0. https://www.rfc-editor.org/rfc/rfc9162.html
- The Update Framework Specification. https://theupdateframework.github.io/specification/latest/
