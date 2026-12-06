# R013 — Identity Recovery Without the Original Private Key

**Protocol track:** CPIE-003  
**Status:** Research draft and synthetic prototype specification  
**Date:** 2026-12-06

## Abstract
This paper studies recovery of a continuity identity when its original private key is unavailable or suspected compromised. Ordinary key rotation depends on authorization by the old key and therefore cannot solve complete key loss. CPIE-003 explores a separately governed threshold-recovery path: a configured number of pre-enrolled custodians approve a narrowly scoped successor-key statement, and the successor key proves possession. The verifier enforces a monotonic recovery epoch, previous-key commitment and bounded validity interval. This design is a synthetic research proposal, not a deployed recovery service.

## Research question
Can a continuity identity be recovered without the original private key while resisting unilateral takeover, replay and unauthorized successor-key substitution?

## Distinguishing failure states
1. **Lost key:** no evidence that an attacker controls the old key, but the holder cannot use it.
2. **Compromised key:** an attacker may sign valid messages using the old key.
3. **Unavailable enrollment authority:** the original issuer cannot approve or adjudicate recovery.
4. **Custodian compromise:** one or more recovery custodians may be controlled by an attacker.
5. **Holder unavailable or disputed:** recovery approvals cannot by themselves establish that the requester is the same human.

These states have different threat models and must not be collapsed into a single "forgot password" operation.

## Existing foundations and related work
Threshold cryptography, social recovery, multi-party authorization, public-key rotation, credential status/revocation and account recovery are established areas. CPIE-003 must be compared with deployed account recovery designs, threshold signature schemes, decentralized identity recovery and key-management standards. The proposed use of multiple Ed25519 signatures is a threshold *approval policy*, not a threshold signature scheme: every approval remains individually verifiable.

## Hypotheses
H1: A verifier can accept a recovery statement without the old private key when enough independently trusted recovery custodians sign the same statement.
H2: Binding the statement to identity, recovery epoch, previous-key fingerprint, successor public key, request identifier and validity interval prevents simple substitution and replay under a verifier that maintains epoch state.
H3: A successor-key proof of possession prevents custodians from unknowingly authorizing a key whose private key is unavailable to the recovery requester.

## Proposed protocol model

### Recovery statement
The signed statement binds:
- protocol domain;
- identity reference;
- expected recovery epoch;
- fingerprint of the last trusted public key;
- proposed successor public key;
- unique request identifier;
- issued-at and expiry times.

Every custodian signs exactly this statement. The successor private key signs it as proof of possession. The verifier checks the expected identity, current epoch, previous-key commitment, validity interval, successor proof and required number of distinct trusted custodian approvals.

### Epoch state
The verifier must retain the latest accepted recovery epoch in rollback-resistant state. An accepted recovery advances the epoch atomically. Replaying a previously accepted certificate must fail. If all verifiers lose their epoch state, the protocol cannot independently distinguish an old valid certificate from a current one without an external freshness anchor.

### Custodian policy
Custodians must be enrolled before the recovery event. Their independence must be evaluated operationally, not inferred from different IDs. A policy should define threshold, membership, replacement, jurisdiction, availability, conflict-of-interest, revocation, audit and emergency procedures.

### Compromise response
If the old key may be compromised, recovery must revoke or quarantine it and invalidate pending rotations signed by it according to policy. The recovery certificate alone cannot prove whether the key was lost or stolen. That classification requires separate evidence and adjudication.

## Method
Use synthetic Ed25519 keys and identity references. Generate a recovery certificate from independent custodian approvals. Verify success and rejection cases. Do not use real identities or credentials.

## Experiment plan
- Valid threshold certificate.
- Below-threshold approvals.
- Wrong identity or previous-key commitment.
- Stale or repeated recovery epoch.
- Expired/future certificate.
- Duplicate custodian identifier.
- Unknown or revoked custodian.
- Altered approval and successor proof.
- Colluding custodians at and below the configured threshold.
- Custodian outage and verifier state loss.
- Concurrent competing recovery requests.
- Recovery followed by normal key rotation.

## Security analysis
- If the threshold number of custodians collude or are compromised, an attacker may authorize takeover.
- Custodian independence is a governance property; cryptography cannot guarantee it.
- A valid recovery certificate does not prove that the requester is the original human.
- A stolen recovery key can be used within its authority.
- A clock-based expiry depends on trustworthy time.
- Epoch rollback can enable replay; verifier state needs durable anti-rollback protection.
- A recovery request ID helps correlate and audit requests but does not itself prevent replay unless verifiers record accepted requests or enforce epochs.
- Custodian approvals reveal a recovery event and may expose relationship metadata.
- Recovery must have clear dispute, notification, appeal and audit paths.

## Privacy and governance
Avoid collecting new DNA or broad location histories as a default recovery factor. Recovery evidence should be purpose-limited and minimized. Biological or location evidence, if ever considered, must use separate consent, legal basis, independent validation and retention controls. Custodians should not see unrelated identity history.

## Limitations
The prototype uses individually signed Ed25519 approvals, not a threshold signature, MPC protocol or hardware-backed key custody. It does not implement durable epoch storage, revocation registry, trusted time, identity proofing, custodian enrollment, notification, dispute resolution, distributed concurrency control or legal adjudication.

## Measured results
No performance or adversarial results are claimed until CI and controlled experiments complete.

## Conclusion
A separate recovery authority can make continuity recovery possible without the old private key, but it shifts trust to the recovery governance system. The security question is therefore not whether the old key can be bypassed; it is whether recovery authority is pre-established, independently controlled, auditable, revocable and resistant to replay.

## Open questions
1. What evidence should distinguish key loss from key compromise?
2. What threshold and custodian-diversity policy is justified by a quantified threat model?
3. How is epoch state protected across offline and newly enrolled verifiers?
4. How are simultaneous conflicting recovery requests resolved?
5. How can a human challenge an incorrect recovery without exposing excessive personal data?
6. What recovery design remains available if the enrollment authority and some custodians disappear?

## References for literature review
- NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- NIST SP 800-63-4, Digital Identity Guidelines: https://csrc.nist.gov/pubs/sp/800/63/4/final
- RFC 9162, Certificate Transparency Version 2.0: https://www.rfc-editor.org/rfc/rfc9162.html
- W3C Verifiable Credentials Data Model v2.0: https://www.w3.org/TR/vc-data-model/

Working draft; not peer-reviewed, not a security certification and not a novelty or patentability opinion.
