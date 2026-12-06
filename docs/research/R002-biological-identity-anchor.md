# R002 — Biological Identity Anchor and DNA Evidence Boundaries

**Status:** Preliminary research baseline; complete source review pending.

## Research question
How could DNA-derived evidence participate in identity enrollment or re-verification without being treated as a live communication signal or unnecessarily exposing raw genetic data?

## Proposed concept: BIA
The Biological Identity Anchor (BIA) is a protected association between an authorized digital identity enrollment and a DNA-derived reference produced by a qualified laboratory process. The anchor is a governance and verification concept, not a new way to remotely read DNA.

## Evidence pathway
1. Obtain a biological sample under a lawful, informed and documented process.
2. Have an authorized laboratory perform the relevant analysis.
3. Record provenance, method, quality controls and limitations.
4. Store any permitted reference under strict access, encryption, retention and deletion controls.
5. Where technically and legally appropriate, issue a minimal credential or attestation rather than sharing raw genetic data with every verifier.
6. Support correction, revocation, disputes and sample re-analysis.

## Critical limitations
- A call, voice, RF transmission or touchscreen does not expose a person's DNA sequence.
- Conventional forensic DNA profiles do not guarantee distinction between identical twins.
- DNA is highly sensitive and can reveal information beyond identity; purpose limitation and minimization are essential.
- A DNA match is evidence about a biological sample, not proof that the sample provider performed a later call or touched a device.
- Contamination, sample swaps, laboratory error, chain-of-custody failure and population-related statistical interpretation require careful controls.

## Research hypotheses
H1: A privacy-preserving laboratory attestation may be sufficient for some enrollment checks without routine disclosure of raw genetic data.
H2: Separating biological evidence from everyday authentication can reduce exposure.
H3: Biological evidence should be one independently governed evidence source, not a universal tracking key.

## Experiments
Use synthetic profiles and simulated lab attestations only. Test provenance validation, credential revocation, access policy, data deletion and dispute workflows. Do not collect real DNA for this software prototype.

## Open questions
Which jurisdictions and use cases permit the proposed processing? Which laboratory standards and accreditation schemes apply? Can a verifier validate an attestation without learning the underlying profile? What are the retention and deletion obligations?
