# GILTS Threat Model — Initial

## Assets
Continuity secrets; identity commitments; pseudonym mappings; biological attestations; location evidence; communication metadata; interaction events; audit records; recovery material.

## Adversaries
Credential thief; malicious enrolled user; compromised endpoint; malicious verifier; dishonest evidence custodian; insider; replay attacker; network attacker; colluding custodians; data broker.

## Security goals
Confidentiality, integrity, authenticity, availability, purpose limitation, non-repudiation where appropriate, revocation, recovery, auditability and bounded disclosure.

## Threats and controls
| Threat | Initial control direction |
|---|---|
| Replay | Sequence numbers, nonces and freshness windows |
| Tampering | Cryptographic integrity checks |
| Rollback | Monotonic state version and trusted checkpoint |
| Forked identity history | Detect competing successors; quarantine pending resolution |
| Secret compromise | Rotation, revocation and recovery |
| Unauthorized query | Strong caller authentication, authorization and purpose binding |
| Insider misuse | Least privilege, dual control, immutable audit evidence |
| Evidence-source compromise | Provenance, attestation, source trust policy and independent corroboration |
| Metadata leakage | Pairwise pseudonyms, minimization and retention limits |
| False person attribution | Evidence-level taxonomy and explicit uncertainty |

## Prototype threat-model limitation
The initial Python prototype uses HMAC with a shared secret for demonstration. It is not production-grade identity cryptography: key distribution, non-repudiation, secure hardware, rotation and access control are not solved.

## Safety boundary
Do not build covert tracking, unauthorized location acquisition, DNA collection or device surveillance. Test with synthetic data and authorized participants only.
