# CPIE-026 — Adversarial Network Visibility and Evidence Completeness

**Version:** 0.1 research protocol  
**Status:** Synthetic prototype; not production-ready.

## Security invariant
Absence of a valid receipt MUST NOT be interpreted as proof that no event occurred.

## Signed schedule
Coordinator signs a domain-separated canonical transcript binding protocol ID, schedule ID, fresh challenge, window ID, exact expected source IDs, window start/end, receipt deadline and coordinator key ID. Source IDs must be unique. Times are non-negative integer seconds and satisfy start < end <= deadline. Verify the schedule signature against an enrolled coordinator key before processing receipts.

## Signed receipt
Each source signs a domain-separated transcript binding schedule/challenge/window, source ID, outcome, issue time, observed interval, optional SHA-256 evidence commitment and signer key ID.

Outcomes:
- evidence_observed: requires a 32-byte SHA-256 commitment;
- source_reports_no_event: source assertion only;
- source_unavailable: source assertion only.

The observed interval must fall inside the scheduled window. A receipt issued after deadline is retained and marked late. Future issue times beyond configured clock skew are rejected.

## Classification
Each expected source is classified as awaiting_receipt, evidence_not_received, evidence_observed, source_reports_no_event, source_unavailable, a late variant, or duplicate_receipt. Invalid/unexpected receipts and duplicate source receipts fail closed.

The aggregate accepted flag means scheduled receipt coverage is complete under this policy. It does not mean source assertions are true or all real-world events were observed.

## API
- create_observation_schedule
- create_observation_receipt
- verify_observation_schedule
- assess_evidence_completeness

## Validation
Eleven synthetic tests cover deadline silence, missing evidence, no-event distinction, unavailable source, late receipt, duplicates, tampering, challenge replay, schedule tampering, future issue time and malformed commitment.

## Limitations
No proof that expected sources are complete, sources independent, assertions truthful, network delivery successful, events occurred/did not occur, time trusted or global view complete. No live transport, persistent store, correction workflow or production registry. Research only.
