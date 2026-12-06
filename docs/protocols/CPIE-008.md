# CPIE-008 — Independent Trust Anchoring and Rollback Detection

**Status:** Research protocol draft. Witnessed-checkpoint verification is implemented as a synthetic prototype. Durable verifier-state protection, network gossip, witness governance and consensus are not implemented.

## 1. Research question

Can a verifier detect a restored, stale or conflicting identity history when the local database and its signatures are internally valid?

The design separates the system making a checkpoint from independent witnesses that attest to the checkpoint, and from the verifier that remembers its previously trusted checkpoint.

## 2. Threat model

An attacker may restore an older valid database snapshot, present an old but correctly signed checkpoint, present two different histories with the same checkpoint size to different verifiers, control one or more witnesses, replay old witness attestations, or suppress and delay witness responses.

The prototype does not assume that a cryptographic signature proves freshness. Signatures authenticate a statement by a key; they do not prove that the statement is the newest statement.

## 3. Roles and trust assumptions

- Checkpoint publisher: creates and signs a checkpoint for an identity history.
- Witness: independently observes a checkpoint and signs (identity reference, checkpoint size, head digest).
- Verifier: validates witness signatures and quorum, compares the checkpoint to its previously trusted checkpoint, and stores the new trusted floor.
- Trust policy: defines witness public keys, required quorum and governance for adding or removing witnesses.

Witnesses must be operationally and administratively independent for quorum to provide meaningful resilience. Three keys controlled by one operator are not three independent trust domains.

## 4. Verification rules

For identity I and proposed checkpoint C=(n,h), with verifier's previous trusted checkpoint P=(p,g):

1. Verify observed signatures against configured witness keys first. If valid configured witnesses attest to two distinct head digests for the same size, return split_view_detected; unauthenticated or unknown-key statements must not trigger a split-view decision.
2. Verify signatures from distinct configured witness IDs over the exact tuple (I,n,h).
3. Require at least q valid distinct witnesses.
4. If n < p, reject stale_checkpoint.
5. If n = p and h differs from g, reject fork_detected.
6. If n = p and h = g, accept unchanged.
7. If n > p, require independently verified chain extension before advanced.
8. Persist (I,n,h) in rollback-resistant verifier state before treating it as the new trusted floor.

The current code implements steps 1–7. The caller remains responsible for validating the checkpoint publisher's signature, proving chain extension, and protecting the prior trusted tuple.

## 5. Implementation

- src/gilts_continuity/anchoring.py: witnessed checkpoint decision logic.
- tests/test_cpie008_anchoring.py: synthetic witness quorum, untrusted witness, split-view, stale checkpoint, fork, extension gate and unchanged checkpoint tests.
- Reuses existing Ed25519 witness attestation primitives from CPIE-002. No new cryptographic primitive is introduced.

## 6. Why this is not consensus

A quorum is meaningful only under an explicit trust and failure model. This prototype does not provide Byzantine fault tolerant consensus, global ordering, witness discovery, gossip, or guaranteed visibility of every fork. A malicious publisher may show different views to isolated witness groups; a verifier can only detect conflicts it observes or learns through gossip.

The witness signatures are statements about a checkpoint tuple, not proofs that the witness independently inspected every underlying event. Operating procedures must define how witnesses obtain and validate checkpoint data.

## 7. Rollback boundary

The verifier's prior trusted tuple is security-critical. If an attacker can roll back both the application database and the verifier's remembered tuple, the local comparison offers no protection. The prior tuple must be anchored outside the publisher's rollback domain, for example in a separately administered witness service, hardware-backed monotonic state, or another independently protected store. Each option has availability, cost, privacy and governance trade-offs.

A remote witness service itself needs protection against rollback and split views. Merely moving the database to another server does not solve the trust problem.

## 8. Privacy

Witnesses should receive only the minimum checkpoint tuple required by policy. A stable identity reference can enable cross-event correlation. Production designs should evaluate pairwise/contextual references, retention limits, access control and whether witnesses can attest to opaque commitments without learning identity attributes.

## 9. Acceptance criteria

- [x] Require a configurable quorum of distinct trusted witness keys.
- [x] Synthetic CPIE-008 suite passed in GitHub Actions as part of the 99-test repository suite.
- [x] Reject untrusted witness signatures.
- [x] Detect conflicting observed heads at the same identity and checkpoint size.
- [x] Reject checkpoints below the verifier's remembered size.
- [x] Reject same-size head changes.
- [x] Require verified chain extension before advancing.
- [ ] Persist verifier trusted floors in an independently protected store.
- [ ] Multi-process and network witness integration tests.
- [ ] Witness gossip and split-view convergence experiments.
- [ ] Witness compromise, collusion and outage simulations.
- [ ] Independent review of trust policy and implementation.

## 10. Conclusion

CPIE-008 demonstrates bounded decision logic for validating witnessed checkpoints against a verifier's prior trust floor. It does not make local state intrinsically permanent, and it does not establish global consensus. The next experiments must test how independently operated witnesses exchange observations and how a verifier protects its remembered checkpoint against rollback.
