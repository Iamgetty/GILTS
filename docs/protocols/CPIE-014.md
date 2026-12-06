# CPIE-014 — Causal Evidence Graph and Partition Reconciliation

**Status:** v0.1 synthetic research prototype; full repository CI passed 162 tests in 12.499 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47693762145).

## Event envelope

Each event binds:
- protocol identifier `GILTS-CPIE-014-CAUSAL-EVENT-001`;
- identity reference;
- domain identifier and domain-local sequence;
- sorted, unique parent event IDs;
- SHA-256 digest of payload;
- key identifier;
- Ed25519 signature and derived event ID.

Payload bytes are not transmitted by this reference primitive.

## Reconciliation outcomes

- `reconciled_linear_history`: all received events verify, parent links resolve, no concurrency detected.
- `reconciled_with_concurrency`: all parent links resolve; independent branches remain concurrent.
- `authenticated_domain_fork`: same domain and sequence has multiple valid event IDs; all are retained.
- `incomplete_history`: one or more parents are missing; received events remain available.
- Invalid or foreign-identity events are excluded and counted in the explanation.

## Safety rule

No majority, event count, timestamp or lexicographic event ID chooses a winner. Deterministic output ordering is presentation only.

## Trust assumptions and limitations

Domain public keys are configured out of band. Distinct domain IDs do not prove independent ownership. A signature proves key control, not event truth. No network transport, consensus, discovery, conflict adjudication, production persistence or human identity verification is included.
