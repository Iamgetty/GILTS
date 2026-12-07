# CPIE-003 — Threshold Recovery Without the Original Key

**Version:** 0.1-draft  
**Status:** Synthetic research protocol; not standardized or production-ready

## 1. Purpose
CPIE-003 defines a recovery path independent of the original private key. It is separate from ordinary key rotation, which requires authorization by the currently trusted key.

## 2. Recovery statement
The canonical statement binds:
- protocol domain;
- identity reference;
- recovery epoch;
- SHA-256 fingerprint of the last trusted public key;
- proposed successor public key;
- request identifier;
- issued-at and expiry times.

Every recovery custodian signs the exact same statement. The proposed successor private key also signs it to prove possession.

## 3. Verification
A verifier MUST:
1. compare identity reference with the expected identity;
2. require the exact next recovery epoch;
3. compare the previous-key fingerprint with locally trusted state;
4. enforce the validity interval using trusted time;
5. verify successor-key proof of possession;
6. verify each approval against a pre-enrolled, currently trusted custodian key;
7. reject duplicate custodian identifiers;
8. require the configured number of distinct valid approvals;
9. atomically record the accepted request and advance the recovery epoch.

A successful certificate does not prove real-world identity or establish whether the old key was lost or compromised.

## 4. Recovery policy
The threshold, custodian roster, custodian independence, key lifecycle, revocation, replacement, emergency procedures, notification, dispute and appeal mechanisms must be established before a recovery event. Distinct identifiers do not prove organizational independence.

## 5. Replay and rollback
The recovery epoch must be retained in rollback-resistant verifier state. A request identifier supports audit and correlation but does not replace durable replay protection. If verifier state is lost, a trusted freshness anchor or external reconciliation is required.

## 6. Compromise handling
A recovery authority must define how the old key and pending operations are revoked or quarantined. CPIE-003 does not infer compromise from a recovery request.

## 7. Non-properties
CPIE-003 does not guarantee honest custodians, human identity, legal authority, secure time, durable storage, global consensus, availability, or safe recovery when the threshold is compromised.

## 8. Prototype
The Python prototype implements canonical recovery statements, individual custodian Ed25519 approvals, successor-key proof of possession, threshold verification, epoch matching and expiry checks. It does not implement persistence, revocation, trusted time, custodian enrollment, concurrency control, MPC or threshold signatures.
