# GILTS

**Global Identity & Location Tracking System** — working project title.

GILTS is an independent research and software project investigating privacy-preserving identity continuity, biological-reference governance, authorized location evidence, communication-event verification and device-interaction attribution.

> **Status:** early-stage research and synthetic prototype. Proposed global capabilities are not implemented or demonstrated.

## Start here
- [Project charter](docs/PROJECT_CHARTER.md)
- [Research register R001–R012](docs/RESEARCH_REGISTER.md)
- [Proposed architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [CPIE-001 protocol](docs/protocols/CPIE-001.md)
- [CPIE-002 protocol](docs/protocols/CPIE-002.md)
- [R012 — Independent-system continuity](docs/research/R012-independent-system-continuity.md)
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

The synthetic prototype uses Ed25519 signatures and SHA-256 linked records. CPIE-002 adds dual-signed key succession, witness attestations and observed checkpoint-fork reporting. It does not collect DNA, access telecom networks, locate people or identify people touching devices. No distributed consensus or production recovery is implemented.

The verifier must receive independently enrolled trusted keys; a key embedded in an untrusted record is not proof of real-world identity. A witness quorum is meaningful only under an explicit trust and independence policy.

## Research integrity
DNA cannot be read from a call, voice or ordinary radio signal. Device location is not automatically a person's location. Touch detection is not human identification. Caller-only participation cannot guarantee access to receiver-side location or sensors. Simulations are not field results. Existing standards and cryptographic primitives must be credited accurately.

## Independence
GILTS has its own repository, research programme and implementation. It is not a module or extension of another project.
