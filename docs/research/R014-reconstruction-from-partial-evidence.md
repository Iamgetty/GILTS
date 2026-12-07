# R014 — Reconstruction from Partial Authenticated Evidence

**Protocol track:** CPIE-004  
**Status:** Research draft and synthetic prototype  
**Date:** 2026-12-06

## Abstract
This paper investigates whether a verifier can reconstruct a minimum trustworthy identity-continuity view from independently issued evidence fragments without retrieving a complete central identity record. CPIE-004 models each fragment as a signed, time-bounded claim digest bound to an identity reference, identity epoch, evidence category, issuer and sequence. A verifier checks issuer trust, signatures, validity and revocation, then applies per-category quorum policy. Competing quorum-backed values are surfaced as conflicts; the verifier does not select a winner. The prototype is a synthetic evidence aggregator, not a distributed database, consensus system, biological identity system or proof of a human identity.

## Research question
Can a verifier derive a minimal, auditable identity-continuity view from partial authenticated evidence held by independent authorities while explicitly representing missing, stale, revoked and contradictory evidence?

## Definitions
- Evidence fragment: a signed assertion containing a claim digest and provenance metadata.
- Claim digest: a cryptographic commitment to a canonicalized claim; it is not the claim itself.
- Issuer: a key holder whose public key is independently enrolled in the verifier's trust policy.
- Identity epoch: a monotonically managed version of the identity-continuity state.
- Category quorum: minimum number of distinct trusted issuers supporting the same digest for a category.
- Reconstruction: assembling the minimum set of category-level claim commitments needed by a policy.
- Conflict: two distinct digests for one category each receive the required quorum.
- Dissent: a valid non-quorum digest differs from the quorum-backed digest.
- Equivocation: one issuer signs multiple values for the same identity epoch and evidence category.

## Related work
This work intersects verifiable credentials, federated identity, transparency logs, event sourcing, distributed databases, threshold authorization and evidence provenance. W3C Verifiable Credentials provide issuer/holder/verifier concepts and signed claims; RFC 9162 defines a transparency-log model; distributed systems research studies partial failure, consistency and split views. GILTS does not claim to invent signed assertions, digests, quorums or distributed evidence. The potential research contribution is a carefully scoped identity-continuity evidence profile, its conflict semantics and measured behavior under partial authority failure.

## Hypotheses
H1: A verifier can validate fragments without obtaining the underlying claim payload, if the task only requires verifying agreement on a claim commitment.
H2: Per-category distinct-issuer quorum can prevent one issuer from unilaterally satisfying a category policy.
H3: Missing evidence and conflicting quorum-backed claims can be represented explicitly without silently inventing a complete state.
H4: A minimum evidence view can reduce unnecessary disclosure, but claim digests may still leak information through correlation or dictionary attacks.

## Assumptions
Issuer public keys and governance are established outside the protocol. Issuer identifiers represent distinct trust principals only if operational governance makes them independent. The verifier knows the expected identity reference, epoch, quorum policy, trusted time and revocation set. The claim digest was produced from a canonical, schema-defined claim representation. A digest does not establish the truth of the underlying claim.

## Proposed model

### Fragment format
Each fragment binds protocol domain, identity reference, identity epoch, evidence type, claim digest, issuer ID, sequence, issue time and expiry. The issuer signs the canonical representation with Ed25519. A verifier checks the signature against a pre-enrolled issuer key.

### Category reconstruction
The verifier groups valid fragments by category and claim digest. It counts distinct issuer IDs only. A category is reconstructed when one digest receives the configured threshold. If no digest reaches threshold, the category is missing. If multiple digests reach threshold, the category is conflicted and no value is selected. A valid minority value is recorded as dissent. An issuer signing multiple values for one category/epoch is treated as an equivocator and excluded from that category's quorum counts.

### Minimal disclosure
The report contains the category, digest, supporting issuer IDs and count, rather than the underlying claim payload. This is useful only when the verifier needs agreement on the commitment. If the verifier must inspect a claim, a separate selective-disclosure or authorized retrieval protocol is needed.

### Partial authority failure
If enough independent issuers remain for every required category, reconstruction can succeed. If any required category falls below threshold, the result is incomplete. No cryptographic mechanism can manufacture missing evidence or restore an unavailable authority's unreplicated records.

## Method
Use synthetic Ed25519 issuer keys and fabricated identity references. Generate signed evidence fragments with controlled categories, claim digests, epochs and validity intervals. Test quorum completion, missing categories, conflicting quorum-backed claims, minority dissent, issuer revocation, unknown issuers, tampering, expiry, equivocation and duplicate submissions.

## Security and privacy
- A quorum proves that configured keys signed the same digest, not that the underlying claim is true.
- Issuer independence is a governance assumption; separate key IDs may be controlled by one organization.
- Colluding issuers can satisfy a quorum if they meet the threshold.
- A malicious issuer may create denial-of-service pressure through equivocation; the prototype excludes that issuer for the category.
- A claim digest may be vulnerable to dictionary guessing if the claim has low entropy. Use keyed commitments or salted commitments where appropriate, with careful key and salt disclosure policy.
- Time checks depend on trustworthy clocks.
- Revocation data must be fresh and authenticated.
- The verifier's epoch and policy state require durable anti-rollback protection.
- A verifier that sees only one evidence view cannot detect hidden conflicting views.
- Issuer IDs and supporting sets can reveal sensitive relationships and should be minimized.

## Limitations
The prototype does not implement issuer enrollment, revocation distribution, durable epoch state, authenticated gossip, consensus, data availability, proof of claim truth, privacy-preserving commitments, selective disclosure, recovery of missing raw data or legal identity proofing. It does not split information using Shamir secret sharing; it assembles signed commitments. No DNA, telecom, live location or touch sensor data is collected.

## Experiment plan
1. Vary issuer count and quorum thresholds.
2. Simulate unavailable issuers and measure the point at which categories become incomplete.
3. Simulate colluding issuers and quantify quorum takeover thresholds.
4. Simulate partitions where authorities issue conflicting values.
5. Test equivocation and recovery after issuer revocation.
6. Measure verification cost as fragments and categories grow.
7. Evaluate digest dictionary attacks and salted/keyed commitment options.
8. Test whether selective disclosure can reveal a needed claim without exposing unrelated categories.

## Measured results
The initial synthetic test suite covers 12 functional cases. No performance benchmark, adversarial field trial or independent review is claimed.

## Conclusion
CPIE-004 establishes a testable reconstruction model based on independently authenticated fragments. It can report a minimal digest-level view, missing categories, minority dissent and quorum-backed conflicts. Its central limit is also its central honesty rule: reconstruction cannot create evidence that does not exist, and cryptographic agreement does not make a claim true.

## Open questions
1. How should issuers prove organizational and jurisdictional independence?
2. What quorum policy is appropriate under quantified collusion and outage assumptions?
3. How should claim commitments resist dictionary attacks while remaining independently verifiable?
4. How can multiple verifiers compare views and detect split-brain evidence histories?
5. What is the correct protocol for retrieving a claim payload only when necessary?
6. How should correction, deletion and lawful retention interact with immutable evidence commitments?

## References for literature review
- W3C Verifiable Credentials Data Model v2.0: https://www.w3.org/TR/vc-data-model/
- RFC 9162, Certificate Transparency Version 2.0: https://www.rfc-editor.org/rfc/rfc9162.html
- NIST SP 800-63-4, Digital Identity Guidelines: https://csrc.nist.gov/pubs/sp/800/63/4/final
- NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final

Working draft; not peer-reviewed, not a security certification and not a novelty or patentability opinion.
