# CPIE-004 — Reconstruction from Partial Authenticated Evidence

**Version:** 0.1-draft  
**Status:** Synthetic research protocol; not standardized or production-ready

## 1. Purpose
CPIE-004 defines a verifier-side method for assembling a minimum evidence view from signed fragments issued by independent trust principals. It does not fetch or reconstruct complete source records.

## 2. Evidence fragment
A fragment binds:
- protocol domain;
- identity reference and identity epoch;
- evidence category;
- digest of a canonical claim representation;
- issuer identifier and issuer sequence;
- issue and expiry times.

The issuer signs the canonical payload. The verifier MUST validate the signature against a pre-enrolled issuer key and check identity, epoch, validity interval and revocation status.

## 3. Reconstruction policy
The verifier receives a required quorum for each required evidence category. It groups valid fragments by category and claim digest and counts distinct trusted issuer identifiers only.

- One digest reaches quorum: return that digest and supporting issuers.
- No digest reaches quorum: mark the category missing.
- More than one digest reaches quorum: mark the category conflicted and select no winner.
- A valid non-quorum digest differs from the selected quorum digest: record dissent.
- One issuer signs multiple digests for the same category and epoch: exclude that issuer from all quorum counts for that category.

The overall report is accepted only when all required categories have exactly one quorum-backed digest and none is conflicted.

## 4. Minimal disclosure
The reconstructed report contains category, claim digest and supporting issuer provenance. It does not include underlying claim payloads. A separate authorized disclosure mechanism is needed when a verifier must inspect a claim.

## 5. Security assumptions
Issuer enrollment, independence, revocation, trusted time, identity epoch state and quorum policy are external trust inputs. Distinct issuer identifiers do not prove distinct organizations or jurisdictions.

## 6. Non-properties
CPIE-004 does not prove claim truth, legal identity, biological identity, data availability, global consensus, hidden-fork absence or recovery of missing source information. It does not implement secret sharing or threshold signatures.

## 7. Privacy
Low-entropy claim digests may be guessed. Production systems should assess salted or keyed commitments, correlation, issuer metadata, retention and selective disclosure.

## 8. Prototype
Python module implements signed fragments, issuer-key verification, expiry and revocation filtering, distinct-issuer quorum counts, missing-category reporting, equivocation exclusion, dissent reporting and quorum-backed conflict detection. It is a synthetic research implementation only.
