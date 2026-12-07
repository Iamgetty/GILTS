# CPIE-010 — Proof-Gated Witnessed Checkpoint Advancement

**Status:** Research protocol v0.1; synthetic implementation; 116-test repository CI passed.

## Purpose

Compose CPIE-008 witness quorum verification with CPIE-009 Merkle consistency verification. An advancing checkpoint must carry a valid consistency path from the verifier's previously trusted tree head.

## Inputs

- Identity reference.
- Previous trusted tree size and root.
- Proposed tree size and root.
- RFC 9162 consistency proof nodes.
- Proposed checkpoint witness attestations.
- Configured trusted witness public keys and quorum.

## Verification

1. Reject malformed identity or checkpoint inputs.
2. If proposed size is less than previous size, reject as stale.
3. If proposed size equals previous size, require the root to equal the trusted root; accept as unchanged only after witness quorum verification.
4. If proposed size is greater, verify the consistency path against both old and new sizes and roots.
5. If the proof fails, reject with `consistency_proof_invalid`.
6. If it succeeds, verify configured distinct-witness quorum and apply CPIE-008 split-view checks.
7. Accept as advanced only when both proof and witness checks pass.

## Current API

`verify_witnessed_checkpoint_with_consistency(..., consistency_proof=...)` in `src/gilts_continuity/anchoring.py`.

The previous checkpoint is an input supplied by the caller. The caller must persist and protect it against rollback. The legacy `verify_witnessed_checkpoint(..., extension_verified=...)` API remains for compatibility only; it is not the proof-bearing interface.

## Tree-size semantics

For this prototype, checkpoint size equals the number of event leaves. A production profile must specify canonical, versioned event serialization, leaf inclusion rules, signed tree-head format and bootstrap trust.

## Non-goals and limitations

This protocol does not provide consensus, witness gossip, witness independence, durable verifier storage, event truth, data availability or real-world identity proof. A Merkle proof proves commitment consistency only.
