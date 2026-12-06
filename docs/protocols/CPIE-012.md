# CPIE-012 — Challenge-Bound External Witness Floors

**Status:** Protocol v0.1 research prototype; 146-test repository CI passed (10.122 seconds).

## Purpose

Detect verifier-local checkpoint rollback by querying independently maintained witness floors using fresh challenges.

## Witness state

For each identity, a witness stores:
- checkpoint size;
- Merkle root digest;
- monotonic generation counter.

A witness advances only after the caller has validated the checkpoint extension. The witness rejects stale sizes and same-size conflicting roots.

## Fresh floor query

The verifier generates a fresh unpredictable challenge. Each witness signs a receipt binding:
- protocol identifier;
- identity reference;
- checkpoint size and Merkle root;
- witness generation;
- challenge;
- witness ID.

The verifier validates signatures, challenge equality, distinct witness identities and a quorum agreeing on one floor tuple.

## Decision rules

- Quorum floor equals local trusted floor: `trusted_floor_matches`.
- Quorum floor is newer: `local_state_rollback_suspected`.
- Quorum floor is older: `witness_floor_behind_local_state`.
- Same size but different root: `same_size_checkpoint_conflict`.
- No matching fresh quorum: `insufficient_matching_fresh_witness_quorum`.

The verifier must not continue normal sensitive operations after a rollback suspicion or conflicting floor until recovery completes.

## Reference implementation

`WitnessFloorStore` in `src/gilts_continuity/rollback.py` uses SQLite transactions for a single witness's prototype state. `verify_floor_quorum` verifies challenge-bound signatures and compares quorum state with the local floor.

## Explicit assumptions and limitations

SQLite does not prevent restoration of an old database snapshot. Witnesses must have independently protected state and signing keys. A quorum of rolled-back or colluding witnesses can attest to stale state. The prototype demonstrates one-witness rollback tolerance and includes an adversarial test showing two-of-three rollback can fool a two-of-three quorum. It is not a production anti-rollback service.
