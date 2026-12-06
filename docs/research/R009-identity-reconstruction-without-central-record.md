# R009 — Identity Reconstruction Without a Central Identity Record

**Status:** Proposed research paper; research not yet completed.

## Research question
Can a verifier reconstruct a minimal trustworthy identity state from separately protected, authenticated evidence without relying on one central database containing the complete identity history?

## Questions to investigate
1. What minimum evidence is required to establish continuity for a specific purpose?
2. Can evidence be distributed across independent custodians without creating unacceptable availability or collusion risks?
3. How should missing, stale, contradictory or revoked evidence be represented?
4. Can zero-knowledge proofs, verifiable credentials, threshold cryptography, secret sharing and authenticated data structures reduce disclosure?
5. How can a verifier prove that evidence is current and not rolled back?
6. What happens when a custodian becomes unavailable or malicious?
7. How do deletion, retention, legal holds and correction work in a distributed architecture?

## Candidate architecture
- Identity commitment service.
- Independent evidence custodians.
- Credential and key lifecycle service.
- Purpose-bound verification request.
- Policy engine.
- Proof aggregation/reconstruction layer.
- Append-only audit evidence with privacy controls.
- Recovery and revocation workflow.

## Hypotheses
H1: A minimal purpose-specific identity assertion can be reconstructed from separately held proofs.
H2: Distributed custody can reduce single-database exposure but increases availability and coordination complexity.
H3: A verifier should return "insufficient evidence" when required components are unavailable or inconsistent.

## Methodology
Perform a literature and standards review; define threat and trust models; specify protocol; implement synthetic prototype; compare centralized and distributed designs; benchmark availability, latency, disclosure, integrity and recovery.

## Not yet established
No complete literature review, formal proof, benchmark or implementation has been completed for this paper. The proposed architecture must not be described as proven or novel until evaluated.
