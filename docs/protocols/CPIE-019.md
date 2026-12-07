# CPIE-019 — RFC 3161 Timestamp Token Validation Adapter

**Version:** 0.2  
**Status:** adapter implementation; genuine OpenSSL TSA token, TSA chain and archived CRL validated in CI

## Inputs
DER RFC 3161 CMS TimeStampToken; expected message-imprint digest; explicit trusted TSA root certificates (DER); verifier-selected timezone-aware validation time; optional archived CRLs and OCSP responses.

## Validation
1. Require non-empty token and expected digest.
2. Require timezone-aware validation time and explicit trust anchors.
3. Parse CMS ContentInfo and require SignedData.
4. Require encapsulated content type id-ct-TSTInfo.
5. Parse TSTInfo and its message-imprint algorithm identifier.
6. Accept SHA-256 only in version 0.2; require the token and expected imprints to each contain exactly 32 bytes. Reject unsupported algorithms and inconsistent callback requests.
7. Build pyhanko-certvalidator ValidationContext with explicit roots, archived revocation material, allow_fetching=false and CertRevTrustPolicy(REQUIRE_REVINFO).
8. Delegate token signature, TSA path and message-imprint validation to pyHanko.
9. Construct TimestampSignatureStatus from the returned status keyword arguments and accept only a positive bottom_line result.
10. Return timestamp metadata only after delegated success.

## Outcomes
missing_trust_anchors; invalid_expected_imprint; invalid_imprint_length; unsupported_imprint_algorithm; invalid_validation_time; malformed_token; wrong_content_type; wrong_econtent_type; timestamp_validation_failed; timestamp_validated.

## Security semantics
Success means the delegated validator accepted the token for the expected SHA-256 imprint under the supplied trust and revocation context. It does not prove evidence truth, human identity or the correctness of trust-anchor selection. Network fetching is disabled. REQUIRE_REVINFO enforces the configured requirement for revocation information; missing historical material can therefore prevent acceptance.

## Limitations
Unit tests mock the delegated cryptographic validator and the status-object factory. Genuine TSA-signed DER fixtures, certificate/revocation interoperability tests, archival renewal and algorithm-deprecation handling remain required. SHA-256-only is a deliberately narrow profile and must be revisited through an explicit versioned migration, not by silently accepting new algorithms.


## Genuine fixture

The test suite creates a synthetic root CA, issues a TSA certificate with critical timeStamping EKU, creates a CRL, and generates a genuine RFC 3161 CMS TimeStampToken using OpenSSL. The public validator verifies the positive token using explicit DER trust roots and archived DER CRL with `REQUIRE_REVINFO`; no network fetching is enabled. A separate negative test supplies a mismatched expected imprint and must fail.

Validation evidence: 260 full-repository tests passed in 14.902 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710050916). This is a controlled synthetic CA fixture, not production TSA accreditation or broad interoperability proof.
