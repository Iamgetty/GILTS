# R036 — Adversarial Network Visibility and Evidence Completeness

**Protocol:** CPIE-026  
**Status:** Synthetic prototype; no live network or personal-data collection.

## Abstract
A verifier can validate every signature it receives and still have an incomplete view because a source was silent, partitioned, delayed or selectively suppressed. R036 studies how to distinguish a source report of no event from source unavailability and absent evidence. CPIE-026 adds signed observation schedules, challenge-bound receipts and deadline-aware completeness classifications. Missing evidence is never interpreted as proof that an event did not occur.

## Research question
Can GILTS detect and classify evidence gaps caused by silence, selective suppression, partitions, delayed arrival and source unavailability without converting absence of evidence into evidence of absence?

## Definitions
- Observation schedule: coordinator-signed declaration of expected source IDs, a window, challenge and receipt deadline.
- Receipt: source-signed statement that it observed evidence, reports no event, or was unavailable.
- Evidence not received: an expected source supplied no valid receipt after deadline.
- Awaiting receipt: no valid receipt arrived while the deadline remains open.
- Source-reported no-event: a source assertion, not proof of global absence.
- Source unavailable: a source assertion that it could not provide an observation.
- Late receipt: a valid receipt issued after deadline and later received by verifier.

## Related work
In asynchronous distributed systems, silence alone cannot reliably distinguish a failed process from a slow or partitioned one. Fischer, Lynch and Paterson (1985), *Impossibility of Distributed Consensus with One Faulty Process*, Journal of the ACM 32(2), https://doi.org/10.1145/3149.214121, establishes a foundational limitation for deterministic consensus under asynchronous assumptions. CPIE-026 is not a consensus protocol and does not claim to solve that problem.

## Hypotheses
1. An explicit expected-source schedule makes silence a visible completeness gap.
2. Signed receipts distinguish source-reported no-event, source-unavailable and evidence-observed outcomes.
3. Deadline and late-arrival handling can preserve evidence without silently rewriting an earlier gap.
4. Signatures do not prove source observation truth or prevent selective suppression.

## Threat model and assumptions
An adversary may delay, suppress, replay or selectively deliver receipts; partition a source; compromise a source; or influence its reported outcome. Coordinator/source keys are assumed correctly enrolled. Clock and deadline policy are explicit trust inputs. A signature proves key control and transcript integrity, not observation truth.

## Model
The coordinator signs schedule ID, challenge, window ID, expected source set, start/end times, deadline and coordinator key ID. Each source signs schedule/challenge/window scope, source ID, outcome, issue time, observed interval, optional SHA-256 evidence commitment and signer key ID.

The verifier checks coordinator signature, source enrollment, receipt signature, scope, time bounds and commitment shape. Per-source outcomes include evidence observed, source reports no event, source unavailable, awaiting receipt, evidence not received, late variants and duplicate receipt. Missing receipts never become no-event results.

## Method and experiment
Implementation: src/gilts_continuity/cpie026.py  
Tests: tests/test_cpie026.py  
Protocol: docs/protocols/CPIE-026.md

Eleven synthetic tests cover silence before/after deadline, no-event versus missing, unavailable source, late evidence, duplicate receipt, tampering, challenge replay, schedule tampering, future issue time and malformed commitment.

## Results
The prototype emits separate machine-readable statuses for waiting, missing evidence, source-reported no-event, source-unavailable and late receipts. It rejects duplicate receipts and invalid signatures. These are unit-test results, not live network measurements.

## Security and privacy
Use purpose-scoped source identifiers and minimize receipt metadata. Evidence payloads are represented by digests only; low-entropy digests may still leak guessed values. Receipt metadata reveals source participation and timing. Production use requires lawful authority, access controls, retention limits and independent source governance.

## Limitations
- A source can sign a false no-event or unavailable statement.
- Missing receipt cannot distinguish suppression, outage, partition, deliberate silence or no event.
- Deadline judgments depend on clock accuracy; skew allowance is not trusted time.
- Evidence commitments do not validate payload contents.
- A schedule does not prove its expected source set is complete.
- No multi-receipt correction, live transport, peer discovery, source health probe, consensus or production persistence.
- Synthetic keys/records only; no DNA, telecom, location, touch or real-person data.

## Conclusion
CPIE-026 adds an explicit completeness layer. Its contribution is conservative classification: missing receipt is a gap; unavailable is an availability report; no-event is a source assertion. It cannot prove why a source was silent or whether a report is true.

## Open questions
1. Can independent challenge delivery expose coordinator source omission?
2. How should corrections and multiple receipts be reconciled?
3. Can witness-gossiped schedules expose coordinator equivocation?
4. How should unequal source availability affect coverage?
5. How should clock uncertainty be represented without assuming trusted wall time?

## References
- Fischer, M. J., Lynch, N. A., and Paterson, M. S. (1985). *Impossibility of Distributed Consensus with One Faulty Process*. Journal of the ACM 32(2). https://doi.org/10.1145/3149.214121
