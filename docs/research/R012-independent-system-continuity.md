# R012 — Identity Continuity Across Independent Systems

**Status:** CPIE-002 research draft; synthetic prototype scope  
**Date:** 2026-12-06

## Abstract
This paper investigates whether a continuity claim can survive independent changes in cryptographic keys, devices, and verification authorities. It separates key succession from witness agreement and checkpoint conflict detection. A synthetic prototype is proposed using dual-signed key-rotation proofs and independently keyed witness attestations. The model does not establish universal identity, distributed consensus, or real-world personhood.

## Research question
How can a verifier validate identity continuity across independently operated systems while minimizing disclosure of historical identity events?

## Definitions
- Identity reference: protocol-scoped logical handle, not legal identity by itself.
- Continuity key: public key currently authorized by an external enrollment policy.
- Rotation proof: signed statement linking a trusted key to a successor key.
- Witness: independently governed participant attesting to a checkpoint.
- Checkpoint: version/size and digest representing a claimed history prefix.
- Fork: two different heads claimed for the same identity and checkpoint size.
- Quorum: policy-defined minimum of distinct trusted witness attestations.

## Related work
CPIE-001 uses established Ed25519 signatures, SHA-256 digests and linked records. Transparency logs, verifiable credentials, key rotation, threshold signatures and distributed consensus are existing areas. GILTS must be compared with these systems; it does not claim to invent these primitives.

## Hypotheses
H1: A dual-signed transition can show that the currently trusted key authorized a successor and that the successor key holder possesses its private key.
H2: A verifier can establish that a configured number of distinct trusted witnesses attested to the same checkpoint without receiving the full event history.
H3: Multiple observed heads for the same identity/version reveal disagreement but do not determine which head is correct.

## Assumptions
Initial and witness keys are independently enrolled; private keys are controlled; the verifier knows the witness trust set and quorum; revocation and enrollment policy are enforced outside these primitives.

## Proposed model
### Key evolution
A rotation certificate binds identity reference, monotonic rotation sequence, fingerprint of the currently trusted key, old public key and successor public key. Both keys sign the same canonical payload. The old signature authorizes the transition; the new signature proves possession. The verifier advances only after identity, sequence, old-key match, signatures, revocation and enrollment policies pass.

This does not solve lost-key recovery. Recovery requires a separate policy such as threshold custodians, pre-enrolled recovery keys or an external authority. Ordinary rotation and recovery must not be conflated.

### Witness attestation
A witness signs protocol, identity reference, checkpoint size and head digest. The verifier validates signatures against an independently configured witness set, counts distinct witnesses, and checks the configured quorum. All counted attestations must bind the same checkpoint tuple.

### Conflict detection
For the same identity and checkpoint size, multiple observed head digests indicate a fork. The prototype reports the conflict and does not select a winner. Resolution requires an explicit policy, verified extensions, witness governance and possibly adjudication.

### Minimal reconstruction
A verifier may need only the identity reference, current key state, relevant rotation proofs, checkpoint, witness attestations and policy metadata. Sufficiency depends on the claim being verified; it does not prove every historical event, biological identity or location.

## Methodology and experiments
Use generated Ed25519 keys and synthetic identity references. Test valid/invalid rotations, wrong identity and sequence, unknown witnesses, duplicate witness IDs, mismatched checkpoint tuples, quorum thresholds and conflicting heads. Future tests should vary Byzantine/colluding witnesses, partitions, compromise, unavailability and verifier state loss.

## Security and privacy
A compromised old key may authorize a malicious successor. Dual signatures do not prove real-world identity. Quorum security depends on witness independence, governance and compromise thresholds. Witnesses may collude or share an operator. Attestations can leak timing and participation metadata. A quorum certificate does not prove event truth. A verifier seeing only one view cannot detect a hidden fork. Durable anti-rollback state and authenticated synchronization remain necessary.

## Limitations
This is not consensus, production key management or a global identity authority. It lacks secure hardware, custody, revocation registry, recovery governance, persistent witness database, gossip, privacy-preserving proofs, DNA processing, telecom interfaces, live location or touch attribution.

## Measured results
No benchmark or adversarial performance results are reported here. Functional behavior will be reported only after CI execution.

## Conclusion
CPIE-002 proposes testable primitives for key evolution, witness quorum verification and observed checkpoint conflict detection. Its research contribution is a testable protocol profile and explicit trust assumptions, not invention of signatures or quorum systems.

## Open questions
1. What criteria establish witness independence across jurisdictions?
2. What quorum tolerates defined numbers of compromised/unavailable witnesses?
3. How should recovery differ when a key is lost versus compromised?
4. How can split views be detected during network partitions?
5. Can witness participation be proven with less correlation?
6. What minimum evidence supports each class of identity claim?

## References for literature review
- W3C Verifiable Credentials Data Model v2.0: https://www.w3.org/TR/vc-data-model/
- NIST SP 800-63-4: https://csrc.nist.gov/pubs/sp/800/63/4/final
- RFC 9162: https://www.rfc-editor.org/rfc/rfc9162.html
- OpenID4VCI 1.0: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html

Working draft; not peer-reviewed and not a novelty or patentability opinion.
