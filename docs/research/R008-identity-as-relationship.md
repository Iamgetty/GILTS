# R008 — Identity as a Relationship, Not an Object

**Status:** Drafted in research conversation; expanded manuscript pending.

## Central question
Can identity verification be based on authenticated relationships among evidence sources rather than a single complete identity record?

## Proposed relationships
- Biological: authorized laboratory evidence ↔ enrollment.
- Digital: continuity commitment ↔ cryptographic credentials.
- Communication: scoped identity proof ↔ authorized communication event.
- Location: verified identity evidence ↔ authorized location observation.
- Interaction: device attestation ↔ authenticated interaction event.

## Conceptual notation
`I(t) = R(B(t), D(t), C(t), L(t), H(t))`

B, D, C, L and H denote distinct evidence classes. R is a relationship-verification process. This is conceptual notation, not a validated formula or a numerical identity score.

## Core principle
Evidence from one domain does not automatically prove claims in another. A DNA-derived enrollment reference does not prove who made a call; a device location does not prove the owner was present; a touchscreen event does not identify the actor.

## Hypotheses
H1: Separately governed evidence relationships can support purpose-specific verification.
H2: A verifier can obtain a bounded conclusion without receiving every underlying evidence item.
H3: Contradictory or missing evidence should reduce confidence or prevent a conclusion.

## Experiment
Construct a synthetic evidence graph with provenance, confidence, authority, timestamps and revocation. Test minimal disclosure, contradictory evidence, source compromise and missing-source behavior.

## Open question
What formal semantics and policy language are needed so that evidence relationships cannot be misinterpreted as stronger claims than their sources support?
