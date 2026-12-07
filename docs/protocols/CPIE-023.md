# CPIE-023 — Witness Checkpoint Reconciliation with Merkle Consistency Proofs

**Version:** 1 (prototype)  
**Research paper:** R033  
**Status:** Synthetic implementation integrated into CPIE-020; 266-test repository CI passed  
**Depends on:** CPIE-009, CPIE-011, CPIE-021

## 1. Purpose

CPIE-021 v1 requires every counted witness to attest the same publisher-signed tree head. CPIE-023 extends that model to witnesses that observed different tree sizes. It does not accept a larger checkpoint merely because its size is greater. Every smaller authenticated checkpoint must be proven to be an append-only prefix of the unique largest witnessed checkpoint using an RFC 9162 consistency proof.

## 2. Inputs

- CPIE-021 witness attestations;
- trusted witness public-key registry;
- trusted publisher public-key registry;
- expected identity, purpose context, archive commitment and verifier challenge;
- verifier-selected current time and required distinct-witness quorum;
- consistency proofs keyed by (old_size, old_root, new_size, new_root).

Every witness statement is individually checked using the CPIE-021 signature verifier before checkpoint reconciliation.

## 3. Reconciliation algorithm

1. Reject invalid expected digest, invalid quorum/time or malformed proof registry.
2. Verify each witness signature, witness-key trust, publisher tree-head signature, identity/purpose scope, exact archive commitment, challenge and freshness.
3. Reject repeated witness identifiers; duplicate identities never increase quorum.
4. Require the configured number of distinct valid witnesses.
5. Group publisher-authenticated roots by tree size. If any size has more than one root, return authenticated_checkpoint_fork; do not choose a winner.
6. Identify the unique largest witnessed size as the candidate target.
7. For every smaller distinct checkpoint, require a proof keyed to its exact size/root and the candidate target size/root.
8. Verify each proof using CPIE-009's RFC 9162 consistency verifier. Missing or invalid proofs fail closed.
9. Return the target size/root only if every smaller checkpoint is proven to be a prefix of it.

When all witnesses attest the same checkpoint, no consistency proof is needed.

## 4. Outcomes

- witness_quorum_reconciled
- insufficient_fresh_witness_quorum
- duplicate_witness_id
- authenticated_checkpoint_fork
- checkpoint_consistency_proof_missing
- checkpoint_consistency_proof_invalid

## 5. CPIE-020 integration

CPIE-020 accepts an optional witness_consistency_proofs mapping. If omitted, it retains CPIE-021's exact-same-checkpoint rule. If supplied, it uses CPIE-023 and then applies CPIE-022 inclusion verification to the reconciled target checkpoint. The inclusion proof must match the same target size and root returned by CPIE-023.

## 6. Security semantics and limitations

CPIE-023 proves append-only consistency between the observed tree heads supplied to it. It does not prove that witnesses are independent operators, that a publisher has not hidden another view from all supplied witnesses, or that the target is globally current. It is not consensus, majority voting, peer discovery or anti-eclipse protection. The largest checkpoint is selected only after cryptographic consistency checks; a larger but non-extending tree is rejected.

Consistency proofs establish prefix relation, not semantic correctness of events. The underlying publisher key registry, witness key custody, challenge entropy, proof delivery and trust governance remain external assumptions. Same-size conflicting roots remain an unresolved fork and are not adjudicated.

## 7. Implementation and tests

- src/gilts_continuity/cpie023.py
- verify_reconciled_witness_bundle
- ReconciledWitnessDecision
- tests/test_cpie023.py

Tests cover valid multi-size reconciliation, missing proofs, invalid proofs, non-extension despite a larger size, same-size fork detection, same-head quorum and duplicate witness rejection. The full composite integration test now supplies one witness at a smaller tree size and another at a larger tree size, a valid consistency proof, a genuine RFC 3161 token over the exact archive commitment, archived TSA CRL and CPIE-022 inclusion proof against the reconciled target head.

Full repository CI passed 266 tests in 11.045 seconds: https://github.com/Iamgetty/GILTS/actions/runs/47710631275.

All keys, evidence and log leaves are synthetic. This is protocol implementation evidence, not field validation or independent security review.

## 8. References

- RFC 9162, Certificate Transparency Version 2.0, Section 2.1.4: https://www.rfc-editor.org/rfc/rfc9162.html
- GILTS CPIE-009: RFC 9162 Merkle consistency proof primitive.
- GILTS CPIE-021: challenge-bound witness attestations.
- GILTS CPIE-022: archive commitment inclusion proofs.
