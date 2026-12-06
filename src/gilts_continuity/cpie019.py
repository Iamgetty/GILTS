"""CPIE-019 RFC 3161 timestamp validation adapter."""
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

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
    """Validate a CMS timestamp against explicit roots without network fetching."""
    if not isinstance(token_der, bytes) or not token_der:
        return TimestampValidation("malformed_token", None, None, None, "Token must be non-empty DER bytes.")
    if not isinstance(expected_imprint, bytes) or not expected_imprint:
        return TimestampValidation("invalid_expected_imprint", None, None, None, "Expected imprint must be non-empty bytes.")
    if not isinstance(validation_time, datetime) or validation_time.tzinfo is None:
        return TimestampValidation("invalid_validation_time", None, None, None, "Validation time must be timezone-aware.")
    roots = tuple(trusted_roots_der)
    if not roots:
        return TimestampValidation("missing_trust_anchors", None, None, None, "Explicit TSA trust anchors are required.")
    try:
        from asn1crypto import cms, x509
        from pyhanko_certvalidator import ValidationContext
        from pyhanko_certvalidator.policy_decl import CertRevTrustPolicy, REQUIRE_REVINFO
        from pyhanko.sign.validation.generic_cms import validate_tst_signed_data
        from pyhanko.sign.validation.status import TimestampSignatureStatus
    except ImportError:
        return TimestampValidation("validator_unavailable", None, None, None, "Install the archival optional dependency.")
    try:
        ci = cms.ContentInfo.load(token_der)
        if ci["content_type"].native != "signed_data":
            return TimestampValidation("wrong_content_type", None, None, None, "CMS ContentInfo must contain SignedData.")
        sd = ci["content"]
        if sd["encap_content_info"]["content_type"].native != "tst_info":
            return TimestampValidation("wrong_econtent_type", None, None, None, "CMS eContent must be id-ct-TSTInfo.")
        trust_roots = [x509.Certificate.load(cert) for cert in roots]
        context = ValidationContext(trust_roots=trust_roots, moment=validation_time,
            allow_fetching=False, crls=list(archived_crls), ocsps=list(archived_ocsps),
            revinfo_policy=CertRevTrustPolicy(REQUIRE_REVINFO))
        # pyHanko 0.37 returns constructor kwargs, not a status object.
        status_kwargs = await validate_tst_signed_data(
            sd, context, expected_tst_imprint=lambda _hash_algorithm: expected_imprint)
        status = TimestampSignatureStatus(**status_kwargs)
        if not status.bottom_line:
            return TimestampValidation("timestamp_validation_failed", None, None, None,
                "The TSA signature, certificate path, imprint or revocation policy was not accepted.")
        tst = sd["encap_content_info"]["content"]
        return TimestampValidation("timestamp_validated", status.timestamp,
            int(tst["serial_number"].native), tst["policy"].dotted,
            "Delegated CMS signature, TSA path, imprint and supplied revocation checks passed.")
    except Exception as exc:
        # Preserve only the exception class in public status; never include token or certificate data.
        return TimestampValidation("timestamp_validation_failed", None, None, None,
            "Token validation failed (" + type(exc).__name__ + ").")
