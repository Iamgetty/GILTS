# GILTS Proposed Architecture

**Status:** Research architecture, not deployed infrastructure.

## Logical engines
| Engine | Responsibility | Current implementation |
|---|---|---|
| GIE — Global Identity Engine | Enrollment and identity lifecycle | Not implemented |
| GDE — Genetic DNA Engine | Governance of authorized DNA-derived attestations | Not implemented; no raw DNA handling |
| GLE — Global Location Engine | Authorized location evidence and uncertainty | Not implemented |
| TAE — Touch Attribution Engine | Device interaction evidence classification | Not implemented |
| CIE — Communication Intelligence Engine | Communication-event evidence | Not implemented |
| GVE — Global Verification Engine | Policy-bound verification and disclosure | Not implemented |
| BIA — Biological Identity Anchor | Protected biological-reference association | Concept only |
| TLEE — Temporal Location Evidence Engine | Time-indexed location evidence with gaps and provenance | Concept only |
| PIA — Persistent Identity Address | Private logical identity reference | Concept only |
| CSI — Continuous State Identity Engine | Authenticated state transitions and reconstruction | Concept only |
| CPIE — Continuity Proof and Identity Engine | Continuity proofs across rotating representations | Prototype foundation in this repository |
| RBII — Reconstruction-Based Information Infrastructure | Reconstruction from authenticated components | Concept only |
| IWIA — Identity Without Installation Architecture | Participation models beyond ordinary apps | Research only |
| DBI — Dynamic Binary Identity | Evolving cryptographic representation | Research only |

## Proposed evidence pipeline
Evidence source → provenance validation → authorization/purpose check → evidence classification → scoped proof → verification decision → audit and retention enforcement.

## Trust boundaries
Biological laboratories, user devices, telecom operators, identity custodians, verifiers and GILTS services are separate trust domains. A source is not trusted merely because it is connected to the system.

## Location semantics
A location record must state whose/what location was measured (device, network endpoint or person-attested), method, timestamp, accuracy, confidence, jurisdiction, source and gaps. Device location must not silently become a claim about a person.

## Communication semantics
A communication event may establish that an event was reported by a participating source. It does not itself expose DNA or guarantee remote access to the other party's device/location.

## Interaction semantics
Touch detection, device handling, authenticated session and human attribution are separate evidence levels.

## Initial implementation scope
The first software milestone implements only synthetic identity continuity transitions and chain integrity verification. All other engines remain documented interfaces/research modules.
