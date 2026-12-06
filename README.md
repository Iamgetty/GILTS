# GILTS

**Global Identity & Location Tracking System** — working project title.

GILTS is an independent research and software project investigating privacy-preserving identity continuity, biological-reference governance, authorized location evidence, communication-event verification and device-interaction attribution.

> **Status:** early-stage research and synthetic prototype. Proposed global capabilities are not implemented or demonstrated.

## Start here
- [Project charter](docs/PROJECT_CHARTER.md)
- [Research register R001–R009](docs/RESEARCH_REGISTER.md)
- [Proposed architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [Continuity prototype](implementation/README.md)

Research papers are indexed in [the research register](docs/RESEARCH_REGISTER.md) and stored under `docs/research/`. Their status is labelled honestly: some are reconstructed from conversation notes, some are drafts, and R009 is proposed work.

## Run the prototype
Requires Python 3.11 or newer.
```bash
python -m pip install -e .
python -m gilts_continuity
python -m unittest discover -s tests -v
```

The prototype uses synthetic identity labels and a local demonstration secret. It does not collect DNA, access telecom networks, locate people, or identify people touching devices.

## Core principle
GILTS investigates whether identity continuity can remain verifiable while outward identifiers and credentials change. It does not assume continuity can be proven without sufficient recoverable evidence.

## Safety and scientific integrity
DNA cannot be read from a call, voice or ordinary radio signal. A device's location is not automatically a person's location. Touch detection is not human identification. Caller-only participation cannot guarantee access to receiver-side location or sensors. Any future real-world evidence processing requires lawful authority, appropriate consent, privacy safeguards and independent security review.

## Independence
GILTS has its own repository, research programme and implementation. It is not a module or extension of another project.
