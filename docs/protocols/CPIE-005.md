# CPIE-005 — Privacy-Preserving Identity Continuity

**Version:** 0.1-draft  
**Status:** Synthetic research protocol; not standardized or production-ready

## 1. Scope
CPIE-005 explores verifier-scoped pseudonymous references and selective disclosure of issuer-authenticated claims. It does not define a global identity number, biometric identification protocol or zero-knowledge proof system.

## 2. Contextual reference
A holder computes an HMAC-SHA-256 pseudonym from a holder-controlled secret and a domain-separated context containing protocol version, scope and relying-party identifier. A reference is stable only within the same context. The secret MUST NOT be disclosed to relying parties.

Implementations MUST account for secret compromise, rotation, recovery, context naming, and correlation through metadata or shared attributes. This primitive is not an OpenID Connect pairwise subject identifier implementation.

## 3. Selective credential
The issuer signs:
- the set of claim-name/commitment pairs;
- holder public key;
- issue time and expiry time;
- protocol domain.

Each claim commitment uses an independent cryptographically random 256-bit salt and a domain-separated canonical encoding of claim name, value and salt. The holder retains claim values and salts.

## 4. Presentation
The holder selects claims to disclose and sends:
- issuer-signed credential;
- selected claim values and salts;
- verifier identifier;
- verifier nonce;
- holder signature over credential digest, disclosures, verifier identifier and nonce.

The verifier checks issuer trust, issuer signature, validity interval, each commitment opening, required claims, exact verifier identifier, expected nonce and holder signature.

The verifier MUST generate unpredictable nonces, bind them to a verifier session and reject reuse. The prototype accepts an expected nonce but does not implement nonce generation or replay-state persistence.

## 5. Security properties and non-properties
The prototype demonstrates selective release of committed claims, issuer authenticity of the commitment set, holder-key possession and verifier/nonce binding.

It does NOT prove arbitrary predicates over hidden values, implement zero-knowledge proofs, establish real-world human identity, prevent all correlation, or provide revocation. Issuer signatures authenticate the commitment set, not the truth of claims.

## 6. Relationship to existing standards
CPIE-005 is not SD-JWT (RFC 9901), OpenID Connect pairwise subject identifiers, W3C BBS cryptosuite or a Verifiable Credential Data Integrity profile. Interoperability should prefer established standards where they meet requirements.

## 7. Prototype
Python module gilts_continuity.privacy implements HMAC context references, salted attribute commitments, Ed25519 issuer signatures, selective openings and holder-signed verifier-bound presentations.
