# R024 — Causal Identity Evidence Graphs Across Network Partitions

**Protocol:** CPIE-014 v0.1
**Status:** Synthetic reference implementation; full repository CI passed 162 tests in 12.499 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47693762145).

## Abstract

This paper investigates identity continuity when independent networks remain operational during disconnection and later reconnect. Instead of forcing all updates into one total sequence, CPIE-014 models each update as an immutable, domain-signed event that references its causal parents. Reconciliation unions authenticated events, identifies missing parents, detects same-domain sequence forks and preserves concurrent updates. It does not select a canonical identity state or infer truth from majority, event count or timestamps.

## Research question

Can independent domains preserve and later reconstruct a verifiable causal history after a network partition without a continuously available central coordinator?

## Related work

RFC 9162 specifies Merkle consistency proofs for append-only logs and notes that comparing signed tree heads through gossip can expose split views, while leaving gossip itself as active research. Prior distributed-systems work studies post-partition reconciliation and concurrent-version detection. CPIE-014 is a narrow event-graph experiment; it does not claim to invent causal histories, replicated logs, DAGs or conflict-free replicated data types.

- RFC 9162, Sections 2.1.4 and 11.3: https://www.rfc-editor.org/rfc/rfc9162.html
- Asplund and Nadjm-Tehrani, *Post-Partition Reconciliation Protocols for Maintaining Consistency*: https://citeseerx.ist.psu.edu/document?doi=8f3dc45018a9a470cbcf3f0f7889f3ad48d3208d&repid=rep1&type=pdf

## Definitions

- **Causal event:** signed event commitment with identity scope, domain, local sequence, parent event IDs and payload digest.
- **Partition:** a period when domains cannot exchange new evidence.
- **Concurrent events:** events where neither is an ancestor of the other in the authenticated parent graph.
- **Domain fork:** two or more valid events from one domain with the same local sequence.
- **Incomplete history:** at least one referenced parent is absent from the received event set.

## Model

An event ID is SHA-256 over the canonical event transcript and Ed25519 signature. The signature covers protocol domain, identity reference, domain ID, local sequence, sorted parent IDs, payload digest and key ID. Payload bytes are not included; only their digest is committed. Each domain key is explicitly trusted out of band.

Reconciliation verifies events, deduplicates identical event IDs, unions valid evidence, computes missing parents, detects same-domain sequence forks and identifies concurrent pairs. Event IDs are sorted only for deterministic output; that order has no semantic priority.

## Hypotheses

1. Two disconnected replicas can create independently signed updates referencing a shared causal predecessor.
2. Their event sets can be unioned after reconnection without discarding either branch.
3. Concurrent updates are distinguishable from same-domain sequence forks.
4. Missing parent evidence can be reported without pretending the graph is complete.
5. A majority of replicas repeating one branch does not erase a valid competing branch.

## Experiment design

Synthetic domains alpha, beta and gamma use separate Ed25519 keys. Tests cover partition/reconnection, concurrent branches, same-domain forks, missing parents, linear histories, duplicate delivery, foreign identity rejection and preservation of concurrency.

## Security and privacy

Payloads are represented by digests in this prototype, but digests of low-entropy or predictable payloads can leak information through guessing. Production systems need keyed commitments or randomized commitments where appropriate, metadata minimization, access controls, key rotation and explicit retention. A trusted domain key proves which key signed an event, not that the event is factually true or that the domain is institutionally independent.

## Limitations

- No network transport, peer discovery, anti-eclipse defence, consensus, conflict adjudication or production persistence.
- Trust configuration and domain key independence are external assumptions.
- Sequence forks are reported, not resolved. A domain may have legitimate key rollover or recovery semantics that require separate policy.
- Missing parents prevent a complete history claim.
- Concurrency is a graph relation, not proof that updates are semantically compatible.
- No event payload, real identity, DNA, location, telecom or human data is processed.
- This is a synthetic reference model, not a production identity service.

## Results

The full repository test suite passed **162 tests in 12.499 seconds** in GitHub Actions run https://github.com/Iamgetty/GILTS/actions/runs/47693762145. CPIE-014 tests cover partition reconnection, concurrent updates, same-domain forks, missing parents, linear history, duplicate delivery, foreign identity rejection and empty-evidence handling. These are synthetic software tests, not field trials.

## Conclusion

CPIE-014 tests a continuity model where partitioned networks can preserve multiple authenticated branches. Reconnection reconstructs the evidence graph rather than silently rewriting it into a single winner. The next research requirement is explicit semantic adjudication and privacy-safe evidence commitments.
