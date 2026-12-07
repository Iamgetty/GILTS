# CPIE-024 — Independent Witness Trust and Anti-Eclipse Verification

**Version:** 1 (synthetic prototype)  
**Research paper:** R034  
**Depends on:** CPIE-021 and CPIE-023

## 1. Purpose
CPIE-024 evaluates whether a cryptographically valid witness quorum also satisfies declared trust-diversity requirements. Unique witness identifiers do not establish independent operators. Several IDs can be controlled by one organisation or share administration, infrastructure or jurisdiction.

It does not prove operator independence and is not a peer-discovery, gossip, anti-eclipse or consensus protocol.

## 2. Trust profile
Each accepted witness requires an enrolled profile containing witness_id, organization_id, administration_domain, infrastructure_domain and jurisdiction. The registry is an external governance input. Missing profiles fail closed.

## 3. Policy
WitnessDiversityPolicy configures minimum distinct counts for each of the four domains and an optional maximum witnesses per organisation. Defaults require at least two distinct values in each dimension. These defaults are prototype policy, not a universal risk recommendation.

## 4. Verification
1. Run CPIE-023 unchanged. Any signature, scope, challenge, freshness, quorum, fork or consistency failure terminates acceptance.
2. Require a profile for every cryptographically accepted witness.
3. Count unique values independently for each trust dimension.
4. Enforce the optional organisation concentration cap.
5. Return declared_diversity_policy_satisfied only if every threshold passes; otherwise return insufficient_witness_diversity.
6. A successful result retains residual_unquantified eclipse risk.

## 5. Result semantics
- base_checkpoint_verification_failed
- witness_trust_profile_missing
- insufficient_witness_diversity
- declared_diversity_policy_satisfied

The result includes domain counts, largest organisation group and a qualitative eclipse-risk label. No probability or independence score is claimed.

## 6. Anti-eclipse semantics
A quorum may be internally consistent yet incomplete if every supplied witness is isolated from a conflicting view. Diversity profiles cannot detect a view that none of the participants has observed. Cross-domain peer discovery, independent gossip paths, challenge fan-out and externally collected checkpoints remain future research.

## 7. Security and governance
Trust profiles are assertions, not cryptographic facts. Production deployment requires authenticated registry publication, versioning, beneficial-ownership and shared-control review, key custody controls, independent audits and rollback-resistant registry history. Infrastructure and jurisdiction labels are only coarse proxies for common control.

## 8. Implementation and tests
- src/gilts_continuity/cpie024.py
- tests/test_cpie024.py
- assess_witness_diversity
- WitnessTrustProfile
- WitnessDiversityPolicy
- DiversityDecision

All test keys, identities and profiles are synthetic. Passing tests do not establish production readiness.
