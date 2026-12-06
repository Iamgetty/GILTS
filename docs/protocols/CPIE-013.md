# CPIE-013 — Authenticated Witness Gossip and Split-View Reconciliation

**Status:** v0.1 synthetic research prototype; full repository CI passed 154 tests in 12.161 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47693362301).

## Message

A gossip observation binds:
- protocol identifier `GILTS-CPIE-013-GOSSIP-001`;
- trusted peer ID;
- fresh verifier challenge;
- complete CPIE-011 signed tree head;
- peer Ed25519 signature.

Both the publisher signature and peer signature must verify. Identity scope and challenge must match the verifier's request.

## Reconciliation

- Same size + same root: `same_authenticated_head`.
- Same size + different signed roots: `authenticated_fork`; retain both.
- Different sizes without proof: `insufficient_evidence`.
- Different sizes with valid Merkle consistency proof: `same_history_extended`.
- Invalid proof: `inconsistent_history`; retain both.
- Fewer than two distinct trusted peers or invalid/stale reports: `insufficient_evidence`.

No rule selects the largest tree, newest timestamp or majority report as truth. A larger head is accepted as an extension only when the RFC 9162-style consistency proof verifies.

## Implementation

- `src/gilts_continuity/gossip.py`
- `tests/test_cpie013_gossip.py`

## Trust and limitations

Trust peer public keys out of band. Distinct peer IDs do not prove distinct ownership or infrastructure. Challenges must be unpredictable and single-use at the verifier. Gossip requires eventual communication; partitions delay detection. This is not global consensus, peer discovery, an anti-eclipse protocol or production identity adjudication.
