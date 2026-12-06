# R007 — Identity Without a Permanent Identifier

**Status:** Drafted in research conversation; expanded manuscript pending.

## Central question
Can identity continuity remain verifiable when public identifiers, credentials, devices and communication channels change?

## Main hypothesis
The system need not expose one permanent public identifier if it can validate authorized transitions between successive identity states using protected continuity evidence.

## Proposed component
CPIE — Continuity Proof and Identity Engine.

## State model
Let S_t be the current authenticated state, E_t an authorized event, T a transition function and P_t a transition proof.

`S(t+1) = T(S(t), E(t))`

`Verify(S(t), S(t+1), P(t)) = true`

The proof must establish authorization and legitimate succession. It must not be assumed valid merely because two records look related.

## Continuity models
- Cryptographic continuity: successive credentials prove authorized transitions.
- Distributed continuity: multiple authorized participants preserve recovery evidence.
- Biological continuity: a separately protected, authorized DNA-derived reference can support re-verification, subject to R002 limitations.

## Privacy modes
Private continuity: context-specific identifiers, scoped proofs and minimal disclosure.
Authorized continuity: restricted, logged and legally grounded access to evidence needed for a defined purpose.

## Threats
Stolen identifier, copied credential, forged transition, compromised device, duplicated/forked history, lost recovery key and conflicting simultaneous presentations.

## Experiment
Simulate at least 10,000 state transitions, rotate pseudonyms, inject missing/duplicate/invalid transitions, recover after device loss, and measure verification correctness, latency and disclosure. This is a target experiment, not a completed result.

## Conclusion
Continuity proof without a permanent public identifier is a plausible research direction. It still requires sufficient protected evidence; continuity cannot be verified from nothing.
