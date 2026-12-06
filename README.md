# GILTS

**Global Identity & Location Tracking System** — working project title.

GILTS is an independent research and software project investigating privacy-preserving identity continuity, biological-reference governance, authorized location evidence, communication-event verification and device-interaction attribution.

> **Status:** early-stage research and synthetic prototype. Proposed global capabilities are not implemented or demonstrated.

## Start here
- [Project charter](docs/PROJECT_CHARTER.md)
- [Research register R001–R011](docs/RESEARCH_REGISTER.md)
- [Proposed architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [CPIE-001 protocol](docs/protocols/CPIE-001.md)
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

The prototype uses synthetic data, Ed25519 signatures, SHA-256 linked records and signed checkpoints. It does not collect DNA, access telecom networks, locate people or identify people touching devices. The verifier must receive an independently enrolled trusted public key; a key embedded in an untrusted record is not proof of real-world identity.

## Research integrity
DNA cannot be read from a call, voice or ordinary radio signal. Device location is not automatically a person's location. Touch detection is not human identification. Caller-only participation cannot guarantee access to receiver-side location or sensors. Simulations are not field results. Existing standards and cryptographic primitives must be credited accurately.

## Independence
GILTS has its own repository, research programme and implementation. It is not a module or extension of another project.
