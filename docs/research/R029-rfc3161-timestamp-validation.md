# R029 — RFC 3161 Timestamp Token Validation for Portable Evidence

**Protocol:** CPIE-019  
**Status:** adapter implementation; genuine TSA-signed end-to-end fixture pending

## Abstract
CPIE-019 adds a validator adapter for RFC 3161 timestamp tokens. It parses CMS SignedData and TSTInfo envelopes, requires explicit TSA trust anchors, binds the token to an expected message imprint, delegates cryptographic signature and certificate-path validation to pyHanko, and disables network fetching. Historical revocation evaluation is limited to CRL/OCSP material supplied by the archive. Initial tests validate adapter policy and error handling; they do not yet demonstrate a genuine TSA-signed end-to-end validation.

## Research question
Can GILTS validate a portable RFC 3161 timestamp against the exact expected digest and an explicit trust policy without depending on an online TSA at verification time?

## Related work
RFC 3161 defines the timestamp token as CMS SignedData containing DER-encoded TSTInfo. TSTInfo includes a message imprint, serial number, policy and generation time. A verifier must validate the token, confirm the certificate identifier and imprint, and assess TSA certificate status. [1]

RFC 5816 updates RFC 3161 to permit ESSCertIDv2, supporting certificate identification with algorithms beyond SHA-1. [2]

pyHanko exposes a CMS timestamp validator accepting SignedData, a pyhanko-certvalidator ValidationContext and an expected-imprint callback. Its validation context supports explicit roots, a validation time, archived CRLs/OCSP responses and disabled network fetching. [3][4]

## Design
The function validate_rfc3161_timestamp accepts DER token bytes, expected imprint bytes, explicit root certificates, timezone-aware validation time and optional archived CRL/OCSP material. It rejects missing roots, malformed CMS and incorrect content types. It sets allow_fetching=false and applies CertRevTrustPolicy(REQUIRE_REVINFO), then delegates CMS signature, TSA certificate path and message-imprint validation to pyHanko. The adapter constructs TimestampSignatureStatus from the validator's returned keyword arguments and accepts only a positive bottom_line result.

### CPIE-019 digest algorithm profile
The adapter now explicitly permits **SHA-256 only**. It parses the hash algorithm identifier from TSTInfo before invoking the delegated validator, rejects unsupported algorithms, and requires both the token imprint and expected imprint to be exactly 32 bytes. The pyHanko expected-imprint callback also rejects any algorithm request inconsistent with the parsed TSTInfo algorithm. This avoids an algorithm-confusion condition in which the same expected bytes could be returned regardless of the hash algorithm requested by the validator.

This is a deliberately narrow initial profile, not a claim that SHA-256 is universally sufficient for all future archival periods. Algorithm agility and migration policy remain open work.

## Experiment
The synthetic adapter suite covers explicit trust requirements, timezone-aware validation time, wrong CMS content type, wrong encapsulated content type, unsupported hash algorithm, wrong token digest length, wrong expected digest length, validator delegation policy, rejected validator status and empty imprint rejection. The positive-path test isolates the adapter from pyHanko's internal status-object implementation by mocking the status factory; it verifies that returned status fields are passed through and that only an accepted bottom-line result is mapped to success.

## Results
These tests exercise adapter policy wiring and parser/error handling. The delegated cryptographic validator and status factory are mocked; no claim of successful validation of a genuine TSA token is made. A genuine TSA-signed DER fixture and adversarial interoperability tests remain required. The updated CI run for the algorithm-profile change is pending.

## Security and limitations
- Trust roots must be selected by verifier policy; attacker-controlled roots defeat validation.
- Network fetching is disabled. The archive must carry required certificates and revocation evidence.
- REQUIRE_REVINFO can reject a token when required historical revocation evidence is missing.
- Validation time is verifier-supplied and must not be confused with the token's claimed genTime.
- A valid timestamp establishes a trusted time assertion over a digest, not the truth of evidence or identity of a person.
- SHA-256-only is the current protocol profile; unsupported algorithms are rejected rather than silently interpreted.
- No independent review of pyHanko or this adapter has occurred.

## Conclusion
CPIE-019 establishes a standards-based validation boundary and explicit trust inputs. It is not a complete end-to-end RFC 3161 milestone until genuine TSA-signed fixtures and adversarial interoperability tests pass.

## Open questions
1. How should GILTS package trust roots and cross-certificates with versioned policy?
2. How should archived OCSP/CRL freshness and retroactive revocation be evaluated?
3. How should timestamp chains be renewed before algorithms become weak?
4. Which TSA policy OIDs should be permitted for different evidence classes?
5. What migration process should replace SHA-256 when policy or cryptanalytic developments require it?

## References
1. Adams et al., [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161), 2001.
2. Santesson & Pope, [RFC 5816](https://www.rfc-editor.org/rfc/rfc5816), 2010.
3. pyHanko, [CMS timestamp validation API](https://docs.pyhanko.eu/en/v0.37.0/api-docs/pyhanko.sign.validation.html).
4. pyHanko, [ValidationContext API](https://docs.pyhanko.eu/en/v0.37.0/api-docs/pyhanko_certvalidator.html).


## Genuine cryptographic fixture result

The test suite now creates a private synthetic root CA and a TSA end-entity certificate with critical `timeStamping` EKU using the OpenSSL CLI. It generates a locally signed CRL, obtains an RFC 3161 TimeStampToken from OpenSSL, converts trust material to DER, and validates the token through the public CPIE-019 entry point. The validator uses explicit root trust, archived CRL material, `REQUIRE_REVINFO` and `allow_fetching=False`.

The end-to-end fixture verifies a positive token and rejects a token when the verifier supplies a different expected imprint. Full repository CI passed **260 tests in 14.902 seconds** on run https://github.com/Iamgetty/GILTS/actions/runs/47710050916. A subsequent cleanup that removed the private test-only no-revocation path passed **260 tests in 9.826 seconds** on run https://github.com/Iamgetty/GILTS/actions/runs/47710068407.

These are locally generated synthetic test certificates and evidence bytes, not a public TSA service or independent CA. The test establishes interoperability with OpenSSL and pyHanko for this controlled profile; it does not establish broad interoperability across commercial TSAs, historical archival revocation, certificate rollover or long-term renewal.
