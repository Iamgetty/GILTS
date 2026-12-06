# R023 — Cross-Domain Witness Gossip and Split-View Reconciliation

**Status:** CPIE-013 research design and synthetic reference implementation; full repository CI passed 154 tests in 12.161 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47693362301).

## Abstract

Independent systems may observe different publisher-signed identity checkpoints, particularly during network partitions or malicious split-view presentation. R023 studies a minimal gossip exchange in which trusted peers relay authenticated tree-head observations bound to a fresh verifier challenge. Reconciliation distinguishes identical heads, authenticated same-size forks, verified append-only extensions and insufficient evidence. Conflicting observations are preserved. No majority, largest tree, latest timestamp or network size is treated as truth.

## Research question

Can independent administrative domains exchange authenticated checkpoint observations after disconnection and detect incompatible histories without introducing an implicit global authority?

## Related work

RFC 9162 defines Merkle tree heads and consistency proofs. Its Section 11.3 describes clients comparing signed tree heads through gossip as a way to detect split views, while explicitly noting that gossip is an active research area and not specified by the RFC. CPIE-013 builds a narrow experimental exchange around existing signed tree heads and Merkle consistency proofs; it does not claim to invent gossip or transparency logs.

Reference: RFC 9162, Certificate Transparency Version 2.0, especially Sections 2.1.4 and 11.3: https://www.rfc-editor.org/rfc/rfc9162.html

## Definitions

- **Publisher head:** CPIE-011 signed tree head scoped to an identity reference.
- **Gossip peer:** an explicitly trusted domain that signs an observation of a publisher head.
- **Fresh challenge:** verifier-supplied unpredictable nonce bound into the peer signature.
- **Split view:** two authenticated observations for the same identity and tree size with different roots.
- **Reconciliation:** a decision based on signatures and Merkle consistency evidence, not a popularity vote.

## Model and method

Each peer signs a CPIE-013 transcript containing protocol identifier, peer ID, challenge and complete CPIE-011 head. A verifier checks both the peer observation signature and publisher signature, identity scope and challenge. At least two distinct trusted peers are required for comparison.

Decision states:
- `same_authenticated_head`: identical size and root.
- `authenticated_fork`: conflicting roots at the same size, or conflicting roots at one of the compared sizes.
- `same_history_extended`: a supplied Merkle consistency proof establishes that the newer head extends the older.
- `inconsistent_history`: supplied proof fails.
- `insufficient_evidence`: stale/unknown/invalid peer, too few independent peers, multiple unpaired sizes, or missing proof.

## Hypotheses

1. A same-size root conflict can be detected without choosing either branch.
2. A larger tree head alone is insufficient to prove it extends a smaller head.
3. A valid Merkle consistency proof can establish append-only extension between two authenticated heads.
4. A network partition may delay detection; absence of conflicting gossip is not proof that no split view exists.

## Experiment design

Synthetic peers and publisher keys only. Test equal heads, same-size fork, valid prefix extension, missing and invalid proofs, stale challenge replay, unknown peers and the rule that a larger head is never selected solely because it is larger.

## Security and privacy

Peer trust is configured explicitly; the protocol does not automatically expand trust from received messages. Challenges mitigate replay of old peer statements, provided verifiers generate unpredictable unique challenges and track their use. Gossip metadata can reveal relationships between domains and identity references; production deployment needs privacy-preserving routing, minimization and retention controls.

## Limitations

- No global consensus, leader election, peer discovery, transport protocol or anti-eclipse mechanism.
- Trusted peer keys and administrative independence remain governance assumptions.
- A malicious peer can lie about what it observed, but cannot forge the publisher head without its key.
- Two peers are a comparison minimum, not a Byzantine quorum guarantee.
- Network partitions postpone comparison; no gossip protocol can compare information that has not been exchanged.
- Multi-size, multi-branch reconciliation is deliberately conservative and may return insufficient evidence.
- This implementation does not reconcile identity claims or select a canonical identity state.
- No production deployment or real-person data is involved.

## Results

The full repository test suite passed **154 tests in 12.161 seconds** in GitHub Actions run https://github.com/Iamgetty/GILTS/actions/runs/47693362301. CPIE-013 includes targeted scenarios for identical authenticated heads, same-size split view, valid Merkle extension, missing proof, invalid proof, stale challenge replay, unknown peer rejection, refusal to select the largest head automatically, and multi-size fork detection. The count includes all repository tests, not only CPIE-013. Results are synthetic software tests, not field trials.

## Conclusion

CPIE-013 adds a narrow, testable mechanism for authenticated cross-domain observation exchange and conservative history comparison. Its core safety rule is non-selection: conflicting histories remain visible until stronger evidence and an explicit governance process resolve them.
