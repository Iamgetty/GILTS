# R035 — Independent Network Observation and Eclipse Detection

**Protocol:** CPIE-025  
**Status:** Synthetic research prototype; path metadata is observer-attested, not independently measured by this implementation.

## Abstract
A diverse witness set can still receive a common incomplete view when network routing or peer selection isolates observers. CPIE-025 explores a narrow first step: challenge-bound, signed observations of a checkpoint from multiple network vantage points, followed by analysis of declared ingress and path-domain overlap. The prototype verifies signature, checkpoint scope, challenge freshness and observer uniqueness. It reports insufficient path diversity or shared declared dependencies. It does not probe networks, establish actual packet paths, prove independent connectivity or guarantee eclipse detection.

## Research question
Can GILTS distinguish independent witness ownership from independent network observations, and expose when apparently separate observations share declared network dependencies?

## Related work
Heilman et al., *Eclipse Attacks on Bitcoin's Peer-to-Peer Network*, USENIX Security 2015, demonstrates that control over a victim's peer connections can isolate its view: https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/heilman. This supports treating peer selection and connectivity as a separate trust dimension from signer identity.

Milolidakis et al., *On the Effectiveness of BGP Hijackers That Evade Public Route Collectors*, IEEE Access 11 (2023), shows that distributed route collectors have incomplete visibility and can miss carefully engineered routing events: https://doi.org/10.1109/ACCESS.2023.3261128. The result warns against equating multiple monitoring vantage points with complete network visibility.

## Definitions
- Network vantage: an independently administered observation point.
- Ingress domain: declared first-hop or access-network domain through which an observation reaches a verifier.
- Path domain: declared network dependency such as an autonomous system, exchange or transit provider.
- Path fingerprint: ordered tuple of declared path-domain identifiers.
- Shared dependency: path-domain overlap between two reported observations.
- Eclipse: an observer is prevented from receiving relevant information outside an adversary-selected network view.

## Hypotheses
1. Witness-key diversity does not imply network-path diversity.
2. Comparing signed path observations can expose declared common dependencies.
3. Even a set of path-diverse observations cannot prove that no hidden view exists, because path metadata may be incomplete or false and routing can change.

## Threat model and assumptions
An adversary may control or influence peer selection, routing, ingress providers, selected network operators or observation delivery. The adversary may suppress observations, delay them, or isolate all observers from an alternative view. Observer signing keys and enrollment are assumed trusted for transcript authenticity only. The prototype does not assume the observer's path assertion is truthful.

## Proposed model
Each observer signs a versioned, domain-separated transcript binding:
- checkpoint reference and SHA-256 root;
- verifier challenge;
- observer identity;
- declared ingress domain;
- ordered path-domain identifiers;
- observation and expiry times.

The verifier checks Ed25519 signature, expected checkpoint and challenge, time window and unique observer ID. It then evaluates configurable minimum observer count, ingress-domain count and distinct path count, plus a maximum allowed pairwise path overlap.

Outcomes distinguish insufficient observation quorum, insufficient ingress diversity, insufficient distinct paths, shared path dependency and declared path diversity satisfaction. A passing result is not labelled eclipse-free.

## Method and synthetic experiment
Implementation: `src/gilts_continuity/cpie025.py`  
Tests: `tests/test_cpie025.py`  
Protocol: `docs/protocols/CPIE-025.md`

Eight synthetic tests cover disjoint declared paths, shared dependency, common ingress, stale challenge window, wrong checkpoint scope, duplicate observer identity, transcript tampering and identical paths.

## Results
The tests verify that signatures bind path metadata and that policy detects the configured overlap. They do not validate actual Internet routes or model live BGP. The prototype has no network scanner, traceroute client, BGP collector, peer discovery or transport.

## Security and privacy
Path metadata may reveal network topology, providers and geography. Production use should use purpose-scoped identifiers, minimize retention, protect registry access and avoid publishing raw IP addresses or detailed traceroutes. Hashing low-entropy identifiers alone does not guarantee privacy. A malicious observer can sign a false path claim; corroboration by independently operated measurement systems is required.

## Limitations
- A signature proves who signed a path statement, not that the route was real.
- Path domains are governance/measurement inputs and may be incomplete or stale.
- Routing is dynamic; one observation is only a time-bounded sample.
- Distinct ingress providers can share upstream transit or control planes.
- Multiple routes can still be controlled by one adversary.
- The verifier cannot detect an unseen network view.
- No real network measurements, field tests or production deployment were performed.

## Conclusion
CPIE-025 makes network-path diversity a separate evidence dimension and provides a conservative signed-observation prototype. Its main result is a limitation-aware assessment, not an anti-eclipse guarantee. A later experiment should consume independently sourced route measurements and simulate selective suppression, partitions and correlated upstream failures.

## Open questions
1. Which independently operated public route measurement sources can be combined safely?
2. How should route changes and transient path churn affect observation freshness?
3. Can independent challenge delivery reveal selective suppression?
4. How can a verifier distinguish a shared upstream dependency from common ownership?
5. What evidence is sufficient to support a path claim without collecting sensitive raw network traces?

## References
- Heilman, E., Kendler, A., Zohar, A., Goldberg, S. (2015). *Eclipse Attacks on Bitcoin's Peer-to-Peer Network*. USENIX Security. https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/heilman
- Milolidakis, A. et al. (2023). *On the Effectiveness of BGP Hijackers That Evade Public Route Collectors*. IEEE Access 11, 31092–31124. https://doi.org/10.1109/ACCESS.2023.3261128
