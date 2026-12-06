# R004 — Dynamic Binary Identity

**Status:** Conceptual research draft; empirical validation pending.

## Research question
Can an identity maintain a stable verifiable commitment while its outward binary representation and cryptographic credentials evolve?

## Core distinction
A changing bit string is not automatically persistent identity or storage. If the old state is discarded and no sufficient recovery information remains, continuity may be lost. Dynamic cryptographic state must be tied to authenticated transitions.

## Proposed model
Maintain a protected logical commitment while rotating context-specific identifiers and credentials. Each transition should be authenticated, sequenced and recoverable under policy.

`S(t+1) = T(S(t), E(t))`

Where S is the authenticated state, E is an authorized event and T is a transition function. This is a design abstraction, not a claim that information exists without physical substrate.

## Hypotheses
H1: Public representation can rotate without losing continuity if a protected transition proof remains verifiable.
H2: Compact authenticated transitions and periodic checkpoints may reduce the need to persist every complete state.
H3: Recovery evidence is necessary if state continuity must survive device loss.

## Risks
Key compromise, rollback, forked histories, replay, missing transitions, clock manipulation, loss of recovery material, collusion and metadata leakage.

## Experiment
Compare a hash-linked event history with periodic checkpoints against a naïve design that overwrites state every millisecond. Measure storage, verification time, tamper detection and recovery. No claim of 604.8 million full records is necessary for a seven-day millisecond time horizon; event-driven evidence and checkpoints should be evaluated.

## Conclusion
Dynamic binary representation is a research direction, not a mechanism for evading physics or eliminating the need for recoverable information.
