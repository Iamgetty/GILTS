# GILTS

**Global Identity & Location Tracking System** — working project title.

GILTS is an independent research and software project investigating privacy-preserving identity continuity, biological-reference governance, authorized location evidence, communication-event verification and device-interaction attribution.

> **Status:** early-stage research and synthetic prototype. Proposed global capabilities are not implemented or demonstrated.

## Start here
- [Project charter](docs/PROJECT_CHARTER.md)\n- [CPIE-024 witness diversity protocol](docs/protocols/CPIE-024.md)\n- [R034 — Independent witness trust and anti-eclipse research](docs/research/R034-independent-witness-trust-anti-eclipse.md)
- [Research register R001–R035](docs/RESEARCH_REGISTER.md)
- [Proposed architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [CPIE-001 protocol](docs/protocols/CPIE-001.md)
- [CPIE-002 protocol](docs/protocols/CPIE-002.md)
- [CPIE-003 protocol](docs/protocols/CPIE-003.md)
- [CPIE-004 protocol](docs/protocols/CPIE-004.md)\n- [CPIE-005 protocol](docs/protocols/CPIE-005.md)\n- [R015 — Privacy-preserving identity continuity](docs/research/R015-privacy-preserving-identity-continuity.md)
- [R012 — Independent-system continuity](docs/research/R012-independent-system-continuity.md)
- [R013 — Recovery without original key](docs/research/R013-recovery-without-original-key.md)
- [R014 — Reconstruction from partial evidence](docs/research/R014-reconstruction-from-partial-evidence.md)
- [Continuity prototype](implementation/README.md)
- [Experiments](experiments/README.md)

## Run
Requires Python 3.11+.
```bash
python -m pip install -e .
python -m gilts_continuity
python -m unittest discover -s tests -v
python experiments/continuity_benchmark.py
```

The synthetic prototype uses Ed25519 signatures and SHA-256 linked records. CPIE-002 adds dual-signed key succession and witness attestations. CPIE-003 adds threshold recovery approvals that do not require the original private key. CPIE-004 assembles a minimum digest-level evidence view from independently signed fragments and reports missing categories, dissent and quorum-backed conflicts. CPIE-005 adds context-scoped pseudonymous references and selective authenticated claim disclosure with holder-key binding; it is not a zero-knowledge proof implementation.

These modules depend on external trust enrollment and policy. They do not implement distributed consensus, durable recovery state, claim truth verification, or production identity recovery. A cryptographic quorum does not by itself prove a real-world human identity.

The project does not collect DNA, access telecom networks, locate people or identify people touching devices.

## Research integrity
DNA cannot be read from a call, voice or ordinary radio signal. Device location is not automatically a person's location. Touch detection is not human identification. Caller-only participation cannot guarantee access to receiver-side location or sensors. Simulations are not field results. Existing standards and cryptographic primitives must be credited accurately.

## Independence
GILTS has its own repository, research programme and implementation. It is not a module or extension of another project.
