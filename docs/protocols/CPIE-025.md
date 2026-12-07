# CPIE-025 — Independent Network Observation and Eclipse Detection

**Version:** 1 (synthetic prototype)  
**Research paper:** R035  
**Depends conceptually on:** CPIE-023 and CPIE-024

## 1. Purpose
CPIE-025 treats network observation diversity as separate from witness-key and operator diversity. It verifies signed, challenge-bound path observations and evaluates declared ingress and path-domain overlap.

It is not a network measurement agent, route collector, peer-discovery protocol or proof of eclipse freedom.

## 2. Observation transcript
A NetworkPathObservation binds checkpoint reference, checkpoint SHA-256 root, verifier challenge, observer ID, ingress domain, ordered path-domain tuple, observation time and expiry. The transcript is versioned and domain-separated before Ed25519 signing.

## 3. Verification
1. Require expected checkpoint reference and root.
2. Require exact verifier challenge.
3. Require observation time not in the future and expiry later than verifier time.
4. Verify observer signature against enrolled observer key.
5. Reject duplicate observer IDs.
6. Evaluate minimum observer count, ingress diversity, distinct ordered paths and maximum pairwise path-domain overlap.

## 4. Outcomes
- insufficient_fresh_observation_quorum
- duplicate_observer_id
- insufficient_ingress_diversity
- insufficient_distinct_paths
- shared_path_dependency_detected
- declared_path_diversity_satisfied

A successful result means only that signed declarations met configured thresholds.

## 5. Policy defaults
Prototype defaults require two observers, two ingress domains, two distinct paths and allow at most one shared path domain per observer pair. These are test defaults, not empirically calibrated production settings.

## 6. Trust and limitations
Observer signatures prove transcript integrity and key control, not actual routing. Path-domain values are assertions from the observation source. Separate providers may share upstream transit, and dynamic routing can change immediately after measurement. No unseen fork can be ruled out from a local set of observations.

## 7. Privacy
Avoid publishing raw IP addresses or detailed traceroutes. Use purpose-scoped identifiers and restricted retention. Hashing low-entropy path identifiers is not sufficient anonymisation by itself.

## 8. Implementation
- src/gilts_continuity/cpie025.py
- tests/test_cpie025.py
- create_network_path_observation
- verify_network_path_observation
- assess_network_path_diversity
- NetworkPathPolicy and NetworkPathDecision

All test identities, keys and path labels are synthetic. Passing tests do not establish production readiness.
