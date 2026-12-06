"""CPIE-019 RFC 3161 timestamp validation adapter."""
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable


SUPPORTED_IMPRINTS = {"sha256": 32}


@dataclass(frozen=True)
class TimestampValidation:
    status: str
    timestamp: datetime | None
    tsa_serial_number: int | None
    tsa_policy_oid: str | None
    detail: str


async def validate_rfc3161_timestamp(*, token_der: bytes, expected_imprint: bytes,
    trusted_roots_der: Iterable[bytes], validation_time: datetime,
    archived_crls: Iterable[bytes] = (), archived_ocsps: Iterable[bytes] = ()) -> TimestampValidation:
    """Production profile: validate the token with mandatory revocation evidence."""
    return await _validate_rfc3161_timestamp(
        token_der=token_der, expected_imprint=expected_imprint,
        trusted_roots_der=trusted_roots_der, validation_time=validation_time,
        archived_crls=archived_crls, archived_ocsps=archived_ocsps,
        _revinfo_policy_name="require",
    )


async def _validate_rfc3161_timestamp(*, token_der: bytes, expected_imprint: bytes,
    trusted_roots_der: Iterable[bytes], validation_time: datetime,
    archived_crls: Iterable[bytes] = (), archived_ocsps: Iterable[bytes] = (),
    _revinfo_policy_name: str = "require") -> TimestampValidation:
    """Validate a CMS timestamp against explicit roots without network fetching.

    The public production entry point always requires revocation information.
    The private helper permits a no-revocation policy solely for isolated
    cryptographic fixture tests; it is not an application-facing mode.
    CPIE-019 currently permits SHA-256 only.
    """
    if not isinstance(token_der, bytes) or not token_der:
        return TimestampValidation("malformed_token", None, None, None, "Token must be non-empty DER bytes.")
    if not isinstance(expected_imprint, bytes) or not expected_imprint:
        return TimestampValidation("invalid_expected_imprint", None, None, None, "Expected imprint must be non-empty bytes.")
    if not isinstance(validation_time, datetime) or validation_time.tzinfo is None:
        return TimestampValidation("invalid_validation_time", None, None, None, "Validation time must be timezone-aware.")
    if _revinfo_policy_name not in {"require", "no-revocation-test-only"}:
        return TimestampValidation("invalid_validation_policy", None, None, None,
            "Unsupported internal timestamp validation policy.")
    roots = tuple(trusted_roots_der)
    if not roots:
        return TimestampValidation("missing_trust_anchors", None, None, None, "Explicit TSA trust anchors are required.")
    try:
        from asn1crypto import cms, x509
        from pyhanko_certvalidator import ValidationContext
        from pyhanko_certvalidator.policy_decl import CertRevTrustPolicy, REQUIRE_REVINFO, NO_REVOCATION
        from pyhanko.sign.validation.generic_cms import validate_tst_signed_data
        from pyhanko.sign.validation.status import TimestampSignatureStatus
    except ImportError:
        return TimestampValidation("validator_unavailable", None, None, None, "Install the archival optional dependency.")
    stage = "CMS parsing"
    try:
        ci = cms.ContentInfo.load(token_der)
        if ci["content_type"].native != "signed_data":
            return TimestampValidation("wrong_content_type", None, None, None, "CMS ContentInfo must contain SignedData.")
        sd = ci["content"]
        if sd["encap_content_info"]["content_type"].native != "tst_info":
            return TimestampValidation("wrong_econtent_type", None, None, None, "CMS eContent must be id-ct-TSTInfo.")
        stage = "TSTInfo parsing"
        tst = sd["encap_content_info"]["content"].parsed
        imprint = tst["message_imprint"]
        algorithm = imprint["hash_algorithm"]["algorithm"].native
        if algorithm not in SUPPORTED_IMPRINTS:
            return TimestampValidation("unsupported_imprint_algorithm", None, None, None,
                "Only SHA-256 message imprints are accepted by this CPIE-019 profile.")
        expected_length = SUPPORTED_IMPRINTS[algorithm]
        token_imprint = imprint["hashed_message"].native
        if len(expected_imprint) != expected_length or len(token_imprint) != expected_length:
            return TimestampValidation("invalid_imprint_length", None, None, None,
                "The expected and token message imprints must match the SHA-256 digest length.")
        stage = "trust-anchor parsing"
        trust_roots = [x509.Certificate.load(cert) for cert in roots]
        stage = "validation-context construction"
        context = ValidationContext(trust_roots=trust_roots, moment=validation_time,
            allow_fetching=False, crls=list(archived_crls), ocsps=list(archived_ocsps),
            revinfo_policy=CertRevTrustPolicy(REQUIRE_REVINFO if _revinfo_policy_name == "require" else NO_REVOCATION))

        def expected_digest(hash_algorithm):
            requested = getattr(hash_algorithm, "native", hash_algorithm)
            if requested != algorithm:
                raise ValueError("pyHanko requested an unsupported or inconsistent imprint algorithm")
            return expected_imprint

        stage = "pyHanko timestamp verification"
        status_kwargs = await validate_tst_signed_data(
            sd, context, expected_tst_imprint=expected_digest)
        stage = "timestamp-status construction"
        status = TimestampSignatureStatus(**status_kwargs)
        stage = "timestamp-status evaluation"
        if not (status.intact and status.valid and status.trusted):
            return TimestampValidation("timestamp_validation_failed", None, None, None,
                "The TSA signature, certificate path, imprint or revocation policy was not accepted.")
        return TimestampValidation("timestamp_validated", status.timestamp,
            int(tst["serial_number"].native), tst["policy"].native,
            "Delegated CMS signature, TSA path, SHA-256 imprint and supplied revocation checks passed.")
    except Exception as exc:
        return TimestampValidation("timestamp_validation_failed", None, None, None,
            f"Token validation failed during {stage} ({type(exc).__name__}).")
