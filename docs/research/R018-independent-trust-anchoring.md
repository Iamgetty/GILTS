# R018 — Independent Trust Anchoring and Rollback Detection

**Research ID:** R018  
**Protocol:** CPIE-008  
**Status:** Prototype implementation; 99-test repository CI passed, including CPIE-008 synthetic cases; not independently reviewed.

## Abstract

A signed state snapshot can be authentic and still be stale. This paper examines how independent witness attestations and verifier-held checkpoint history can expose rollback and split-view behavior in a continuity system. A prototype reuses the project's Ed25519 witness signatures, requires a configurable quorum of distinct trusted witnesses, detects conflicting heads for the same identity and checkpoint size when each head has at least one valid configured-witness signature, and compares a proposed checkpoint with a verifier's previously trusted checkpoint. The prototype is not a consensus protocol and does not protect its own remembered state from rollback.

## 1. Research question

How can a verifier distinguish an authentic historical checkpoint from the latest checkpoint it previously trusted, especially after local state has been restored from an older snapshot?

## 2. Definitions

- Checkpoint: identity reference, monotonically increasing size and digest of the history head.
- Witness attestation: digital signature by a configured witness over the checkpoint tuple.
- Trusted floor: latest checkpoint tuple remembered by a verifier.
- Rollback: replacement of newer state with an older valid state.
- Split view: different head digests presented for the same identity and checkpoint size.
- Quorum: minimum number of distinct configured witness identities required by policy.

## 3. Hypotheses

H1: A verifier can reject stale checkpoints when it retains a trusted floor that is not rolled back with the publisher's database.

H2: Conflicting witnessed heads at the same identity and size can be detected when the verifier receives attestations from both views.

H3: A quorum of distinct signing keys improves resilience only if witness administration and observation are sufficiently independent.

## 4. Related foundations

CPIE-008 builds on digital signatures, append-only transparency logs, consistency proofs and witness monitoring. It does not claim to invent these mechanisms. Certificate Transparency (RFC 9162) specifies Merkle-tree-based append-only logs and consistency proofs; the GILTS prototype instead reuses its existing signed checkpoint tuple and witness primitives. A later research stage should compare GILTS witness behavior with established transparency-log monitors and gossip systems.

Primary reference:
- RFC 9162, Certificate Transparency Version 2.0: https://www.rfc-editor.org/rfc/rfc9162.html

## 5. Proposed model

For identity I, checkpoint C=(n,h), and verifier's previous trusted checkpoint P=(p,g), the verifier checks observed same-size conflicts, verifies q distinct trusted witness signatures over (I,n,h), rejects n<p, rejects n=p where h differs from g, accepts unchanged n=p,h=g, and permits n>p only when chain extension has been independently verified.

The verifier must durably protect P outside the publisher's rollback domain.

## 6. Implementation and method

src/gilts_continuity/anchoring.py composes existing witness attestation and conflict-detection functions. It does not implement new signature algorithms. Tests use generated Ed25519 keys and synthetic identity references. No real identity, DNA, location, telecom or device-interaction data is used.

## 7. Expected security properties

The prototype can reject an insufficient witness quorum, attestations signed by unknown keys, conflicting heads for the same identity and size supported by valid configured-witness signatures, checkpoints older than the verifier's trusted floor, same-size head changes, and forward checkpoints whose chain extension has not been verified.

It can accept an unchanged checkpoint or a forward checkpoint with a valid quorum and caller-confirmed chain extension.

## 8. Limitations

- The verifier's trusted floor is supplied by the caller and is not persisted by this module.
- If both publisher state and verifier state are rolled back, this logic cannot detect the rollback.
- Conflicts are detectable only when conflicting evidence is observed or shared through gossip.
- Quorum security depends on witness independence, key protection and governance.
- The code does not establish Byzantine fault tolerance, consensus, global ordering or witness honesty.
- Witnesses may sign statements without independently validating the underlying history unless their operating policy requires it.
- No production deployment or independent cryptographic review has occurred.

## 9. Measured validation

GitHub Actions run https://github.com/Iamgetty/GILTS/actions/runs/47649281612 completed successfully. The repository suite ran 99 tests in 11.738 seconds. CPIE-008 tests covered quorum acceptance, insufficient quorum, unknown witness rejection, authenticated split-view detection, ignoring unauthenticated and forged-signature conflicting evidence, stale checkpoint rejection, same-size fork rejection, chain-extension gating and unchanged checkpoint acceptance. These are synthetic unit tests, not an independent security assessment.

## 10. Future experiments

1. Build a separately administered witness service with durable monotonic state.
2. Add gossip between witness services and test split-view convergence.
3. Simulate witness collusion, compromise, withholding and network partitions.
4. Compare checkpoint monitoring with RFC 9162 consistency proofs and established transparency-log monitors.
5. Evaluate privacy-preserving witness identifiers and retention policy.

## 11. Conclusion

CPIE-008 turns the rollback problem into an explicit multi-party trust question. A signed checkpoint is not enough; freshness depends on independent observation and a verifier-held trust floor. The prototype demonstrates decision logic, not a complete distributed trust infrastructure.
