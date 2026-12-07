# R034 — Independent Witness Trust and Anti-Eclipse Verification

**Protocol:** CPIE-024  
**Status:** Research and synthetic prototype; governance metadata is not proof of independence.

## Abstract
CPIE-023 reconciles authenticated tree heads when supplied witnesses report different tree sizes. A distinct-witness quorum does not establish that witness operators are independent. Several identifiers may share an organisation, administrator, cloud account, software supply chain, jurisdiction or beneficial controller. This paper defines a policy-based witness-diversity assessment and examines eclipse attacks in which a verifier receives a mutually consistent but incomplete view. The prototype fails closed when enrolled trust profiles are missing or configured diversity thresholds are not met. It cannot prove operational independence or detect a conflicting view that no participating witness has observed.

## Research question
Can a verifier make witness-correlation assumptions explicit, measure declared separation across several control domains, and avoid treating a consistent local quorum as proof of global visibility?

## Definitions
- Witness identity: protocol-level identifier associated with a registered key.
- Organisation domain: legal or governance entity controlling the witness.
- Administration domain: authority or team able to alter witness operation.
- Infrastructure domain: materially shared hosting, network or control-plane dependency.
- Jurisdiction: relevant legal jurisdiction for operator control and compelled access.
- Eclipse: restriction of a participant's observations to a selected subset of the network.
- Declared diversity: separation recorded in a governance trust registry; not independently proven by signatures.

## Hypotheses
1. Unique witness IDs overstate independence when identifiers share control domains.
2. Requiring diversity across organisation, administration, infrastructure and jurisdiction exposes concentration hidden by a simple quorum.
3. No local diversity score proves absence of an unseen conflicting checkpoint without independent discovery and cross-view exchange.

## Threat model and assumptions
An adversary may control several witness keys, compromise a shared cloud or administrator, influence registry enrollment, delay or suppress gossip, or isolate the verifier from honest peers. The publisher may sign incompatible views. Registry administrators and profile assertions are trusted only to the extent defined by governance policy. The prototype assumes the trust registry is authentic and current; it does not implement distribution or independent audit.

## Proposed model
CPIE-024 first invokes CPIE-023 for signature, scope, challenge, freshness, quorum and Merkle consistency checks. It then maps each accepted witness to a trust profile and evaluates minimum distinct counts for organisation, administration, infrastructure and jurisdiction. An optional maximum-per-organisation cap prevents one declared organisation from dominating the accepted set.

The output distinguishes cryptographic checkpoint verification from diversity policy satisfaction. A passing decision is labelled declared_diversity_policy_satisfied, with residual_unquantified eclipse risk. It does not emit an independence probability.

## Method and prototype
Implementation: src/gilts_continuity/cpie024.py  
Tests: tests/test_cpie024.py  
Protocol: docs/protocols/CPIE-024.md

Synthetic tests cover independent declared domains, many IDs under one operator, organisation concentration caps, missing profiles, insufficient cryptographic quorum and configurable thresholds.

## Results
The tests encode expected policy outcomes; they do not measure real-world independence. Full repository CI passed 272 tests in 9.849 seconds, including all six CPIE-024 tests: https://github.com/Iamgetty/GILTS/actions/runs/47711729010. A quorum with three IDs under one organisation fails a two-organisation policy. A quorum whose declared profiles span the configured dimensions passes, but the output explicitly retains unquantified eclipse risk.

## Anti-eclipse analysis
A verifier can be eclipsed even when all received signatures, challenges and consistency proofs are valid. If all received witnesses see the same incomplete log, their agreement proves only agreement among supplied observations. Diversity metadata reduces obvious concentration but does not establish peer-discovery completeness or that independent networks can reach the verifier.

Potential future controls include independently operated peer discovery, outbound and inbound cross-domain gossip, challenge fan-out through separately administered channels, witness-set rotation, externally published checkpoint mirrors, and delayed comparison against independently collected views. Each introduces availability, privacy, Sybil, denial-of-service and governance trade-offs. CPIE-024 does not implement these controls.

## Security and privacy
Trust profiles can expose organisational relationships, infrastructure vendors and jurisdictional dependencies. Production registries should disclose only attributes needed for policy evaluation, potentially using signed registry credentials or privacy-preserving proofs after separate design review. Hiding attributes is not a substitute for proving their correctness. Registry updates require versioning, audit and rollback protection.

## Limitations
- Declared attributes may be false, stale or incomplete.
- Different organisation names do not prove different beneficial ownership.
- Different cloud regions do not prove different control planes.
- Jurisdiction is an imperfect proxy for legal independence.
- No global peer discovery, anti-eclipse network protocol, gossip transport or consensus is implemented.
- No real operators or production infrastructure were evaluated.
- A passing quorum cannot prove that a hidden fork does not exist.

## Conclusion
CPIE-024 makes witness-diversity assumptions explicit and prevents unique IDs from being mistaken for independent operators. It is a governance-aware verifier policy, not an anti-eclipse solution. Future work must test adversarial network visibility and independently validate trust-registry claims.

## Open questions
1. How can beneficial ownership and shared administration be audited without publishing sensitive operator data?
2. What minimum diversity policy is appropriate for different risk classes?
3. How should witness membership changes affect historical verification?
4. How can a verifier obtain independent views under active network isolation?
5. Can privacy-preserving proofs establish registry attributes without making the registry self-authenticating?

## References
- RFC 9162, Certificate Transparency Version 2.0: https://www.rfc-editor.org/rfc/rfc9162.html
- RFC 6962, Certificate Transparency (historical protocol background): https://www.rfc-editor.org/rfc/rfc6962
- Sybil, eclipse and gossip threat models require further primary-source review before production security claims.
