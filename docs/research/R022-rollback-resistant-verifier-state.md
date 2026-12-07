# R022 — Rollback-Resistant Verifier State Through Independent Witness Floors

**Status:** CPIE-012 synthetic protocol and SQLite reference implementation; 146-test repository CI passed in 10.122 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47692843390).

## Abstract

A verifier can lose its trusted checkpoint or have local state restored from an older snapshot. A locally stored monotonic counter or hash chain cannot detect restoration of the entire local state. R022 studies an external witness-floor protocol: independently operated witnesses retain their highest accepted checkpoint, answer fresh challenge-bound queries, and sign their current floor. A verifier compares a quorum of matching fresh responses with its local checkpoint.

## Research question

Can a verifier detect restoration of its own old checkpoint by consulting an independently maintained quorum, without assuming its local storage is rollback-resistant?


## Related work and standards

The Update Framework (TUF) already specifies signed metadata version checks, threshold signatures and rejection of metadata older than the version a client currently trusts. It also addresses freeze attacks through metadata expiry. CPIE-012 is not a new invention of rollback detection; it explores a GILTS-specific external witness-floor quorum for the case where the verifier's own persisted floor may itself have been restored.

NIST SP 800-193 frames platform resiliency around protection, detection and recovery. Its guidance is relevant to the hardware-backed direction, but the current SQLite prototype does not implement a hardware root of trust or platform monotonic counter.

References:
- The Update Framework Specification: https://theupdateframework.github.io/specification/latest/
- NIST SP 800-193, Platform Firmware Resiliency Guidelines: https://csrc.nist.gov/pubs/sp/800/193/final

## Threat model

The adversary may restore a verifier's local database to an earlier valid snapshot, replay old signed receipts, submit duplicate or unknown witness identities, or compromise fewer than the configured witness quorum. The prototype does not assume that SQLite itself is rollback-resistant. The witness quorum's independent custody and key protection are trust assumptions.

## Protocol model

Each witness stores (identity reference, checkpoint size, head digest, generation). A witness advances only after the caller has verified the Merkle extension. It rejects smaller checkpoints and same-size different roots. A challenge query produces a signed receipt binding identity, floor tuple, generation, challenge nonce and witness ID.

The verifier accepts a floor only if:
1. At least the configured number of distinct trusted witnesses return valid signatures.
2. Responses bind the current unpredictable challenge.
3. A quorum agrees on the same size, root and generation.
4. The quorum floor exactly matches the verifier's local checkpoint.

If the quorum floor is newer, the verifier reports `local_state_rollback_suspected`. If it is behind or conflicts at the same size, the verifier refuses to proceed.

## Implementation

- `src/gilts_continuity/rollback.py`: SQLite witness floor store, challenge-bound signed receipts and quorum comparison.
- `tests/test_cpie012_witness_floor.py`: synthetic tests for rollback detection, stale/fork rejection, challenge replay, duplicate/unknown witnesses, tampering, restart persistence, one-witness restoration and quorum compromise.
- The implementation uses Ed25519 and SQLite; no hardware monotonic counter or remote production service is included.

## Results and adversarial experiment

The synthetic experiment demonstrates that a single restored witness is outvoted by two current witnesses in a two-of-three quorum. It also demonstrates a crucial negative result: if two of three witnesses are restored to the same old database snapshot, they can produce a valid stale quorum and fool a two-of-three verifier. The quorum mechanism is therefore only as strong as its independent custody assumptions.

## Security and limitations

- Challenge nonces must be unpredictable, unique per query and tracked by the verifier; this prototype binds the nonce but does not maintain a nonce issuance registry.
- SQLite database files can be copied/restored. A witness's local database is not a hardware-backed monotonic store.
- Witnesses operated by one administrator, cloud account or backup domain are not truly independent.
- A quorum cannot guarantee freshness if the adversary controls or rolls back the quorum threshold.
- The protocol does not provide global consensus, gossip, trusted time, human identity proof or protection against compromised witness signing keys.
- The caller's proof-verification claim is a software boundary; production integration should call the authenticated CPIE-011/CPIE-010 verifier directly rather than rely on a boolean.
- Network partition can prevent quorum and should fail closed; availability trade-offs require explicit policy.

## Conclusion

Independent witness floors can detect a verifier-local rollback when enough witnesses retain newer state. The adversarial test confirms that a quorum does not eliminate rollback; it moves the trust boundary to independent witness custody. The next research question is how to strengthen witness independence and detect colluding split views through gossip and externally anchored checkpoints.
