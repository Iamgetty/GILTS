# R005 — Identity Without Installation and Persistent Identity Address

**Status:** Conceptual research draft; implementation and feasibility review pending.

## Research question
Can some identity verification functions be delivered through participating infrastructure, embedded secure hardware or telecom/network services without requiring a conventional application on every endpoint?

## Models to compare
- Device-resident software.
- SIM/eSIM or secure-element support.
- Modem/baseband or platform hardware support, subject to vendor control.
- Operator/network-side verification.
- Dedicated hardware plus software.
- Hybrid participation by caller, receiver and authorized operator.

## Persistent Identity Address
PIA is a proposed logical reference that can remain independent of a phone number or device. It must not become a publicly enumerable universal identifier. Context-specific pseudonyms and scoped proofs are preferable for privacy.

## Constraints
Caller-only participation cannot guarantee access to receiver-side sensors or precise receiver location. Network-side services require operator support, lawful authority and cross-border governance. Hardware integration requires manufacturers, standards and secure provisioning.

## Evaluation
Compare deployment cost, interoperability, resilience, privacy, offline behavior, revocation, upgradeability, vendor dependency and legal feasibility.

## Conclusion
"Without installation" is a deployment hypothesis, not a claim that no endpoint, network or physical hardware is involved.
