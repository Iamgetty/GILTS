import unittest
import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from asn1crypto import cms, tsp, core
from gilts_continuity.cpie019 import validate_rfc3161_timestamp, _validate_rfc3161_timestamp


class CPIE019Tests(unittest.IsolatedAsyncioTestCase):
    def genuine_openssl_token(self, directory: Path, payload: bytes):
        openssl = shutil.which("openssl")
        if openssl is None:
            self.skipTest("OpenSSL executable is not installed")
        key, cert = directory / "tsa.key", directory / "tsa.crt"
        data, query = directory / "archive.bin", directory / "request.tsq"
        response, config = directory / "response.tsr", directory / "tsa.cnf"
        cert_der = directory / "tsa.der"
        (directory / "serial").write_text("01\n", encoding="ascii")
        data.write_bytes(payload)
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "2",
            "-subj", "/CN=GILTS Synthetic TSA",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature",
            "-addext", "extendedKeyUsage=critical,timeStamping",
        ], check=True, capture_output=True)
        config.write_text(
            "[ tsa ]\ndefault_tsa = tsa_config1\n[ tsa_config1 ]\n"
            f"dir = {directory}\nserial = $dir/serial\ncrypto_device = builtin\n"
            "signer_cert = $dir/tsa.crt\ncerts = $dir/tsa.crt\n"
            "signer_key = $dir/tsa.key\nsigner_digest = sha256\n"
            "default_policy = 1.2.3.4.1\ndigests = sha256\n"
            "accuracy = secs:1\nordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n",
            encoding="ascii",
        )
        subprocess.run([openssl, "ts", "-query", "-data", str(data), "-sha256",
                        "-cert", "-out", str(query)], check=True, capture_output=True)
        subprocess.run([openssl, "ts", "-reply", "-queryfile", str(query),
                        "-config", str(config), "-out", str(response)],
                       check=True, capture_output=True)
        subprocess.run([openssl, "x509", "-in", str(cert), "-outform", "DER",
                        "-out", str(cert_der)], check=True, capture_output=True)
        token = tsp.TimeStampResp.load(response.read_bytes())["time_stamp_token"]
        return token.dump(), cert_der.read_bytes()

    async def test_genuine_openssl_timestamp_token_crypto_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = b"GILTS CPIE-020 synthetic archive commitment fixture"
            token, tsa_cert = self.genuine_openssl_token(Path(temp), payload)
            result = await _validate_rfc3161_timestamp(
                token_der=token, expected_imprint=hashlib.sha256(payload).digest(),
                trusted_roots_der=[tsa_cert], validation_time=datetime.now(timezone.utc),
                _revinfo_policy_name="no-revocation-test-only",
            )
        self.assertEqual(result.status, "timestamp_validated", result.detail)
        self.assertIsNotNone(result.timestamp)
        self.assertIsInstance(result.tsa_serial_number, int)
        self.assertGreater(result.tsa_serial_number, 0)

    async def test_genuine_openssl_timestamp_rejects_wrong_imprint(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = b"GILTS CPIE-020 wrong-imprint fixture"
            token, tsa_cert = self.genuine_openssl_token(Path(temp), payload)
            result = await _validate_rfc3161_timestamp(
                token_der=token, expected_imprint=hashlib.sha256(b"different").digest(),
                trusted_roots_der=[tsa_cert], validation_time=datetime.now(timezone.utc),
                _revinfo_policy_name="no-revocation-test-only",
            )
        self.assertEqual(result.status, "timestamp_validation_failed")

    def token(self, content_type="tst_info", algorithm="sha256", digest=b"x"*32):
        if content_type == "tst_info":
            payload = tsp.TSTInfo({"version":"v1","policy":"1.2.3","message_imprint":{"hash_algorithm":{"algorithm":algorithm},"hashed_message":digest},"serial_number":7,"gen_time":"20261206120000Z"})
        else:
            payload = core.ParsableOctetString(b"synthetic")
        encap = cms.EncapsulatedContentInfo({"content_type": content_type, "content": payload})
        sd = cms.SignedData({"version":"v3","digest_algorithms":[],"encap_content_info":encap,
            "certificates":None,"crls":None,"signer_infos":[]})
        return cms.ContentInfo({"content_type":"signed_data","content":sd}).dump()

    async def test_requires_explicit_trust_anchor(self):
        r = await validate_rfc3161_timestamp(token_der=self.token(), expected_imprint=b"x"*32,
            trusted_roots_der=[], validation_time=datetime.now(timezone.utc))
        self.assertEqual(r.status,"missing_trust_anchors")

    async def test_rejects_naive_validation_time(self):
        r = await validate_rfc3161_timestamp(token_der=self.token(), expected_imprint=b"x"*32,
            trusted_roots_der=[b"root"], validation_time=datetime.now())
        self.assertEqual(r.status,"invalid_validation_time")

    async def test_rejects_wrong_content_type(self):
        token = cms.ContentInfo({"content_type":"data","content":b"abc"}).dump()
        r = await validate_rfc3161_timestamp(token_der=token, expected_imprint=b"x"*32,
            trusted_roots_der=[b"root"], validation_time=datetime.now(timezone.utc))
        self.assertEqual(r.status,"wrong_content_type")

    async def test_rejects_wrong_tst_content_type(self):
        r = await validate_rfc3161_timestamp(token_der=self.token("data"), expected_imprint=b"x"*32,
            trusted_roots_der=[b"root"], validation_time=datetime.now(timezone.utc))
        self.assertEqual(r.status,"wrong_econtent_type")

    async def test_rejects_unsupported_hash_algorithm_before_validator(self):
        r = await validate_rfc3161_timestamp(token_der=self.token(algorithm="sha1"), expected_imprint=b"x"*32,
            trusted_roots_der=[b"root"], validation_time=datetime.now(timezone.utc))
        self.assertEqual(r.status,"unsupported_imprint_algorithm")

    async def test_rejects_wrong_sha256_digest_length(self):
        r = await validate_rfc3161_timestamp(token_der=self.token(digest=b"x"*20), expected_imprint=b"x"*32,
            trusted_roots_der=[b"root"], validation_time=datetime.now(timezone.utc))
        self.assertEqual(r.status,"invalid_imprint_length")

    async def test_rejects_wrong_expected_digest_length(self):
        r = await validate_rfc3161_timestamp(token_der=self.token(), expected_imprint=b"x"*20,
            trusted_roots_der=[b"root"], validation_time=datetime.now(timezone.utc))
        self.assertEqual(r.status,"invalid_imprint_length")

    async def test_delegates_with_fetching_disabled_and_explicit_roots(self):
        mock_status = {
            "intact": True, "valid": True, "trust_problem_indic": None,
            "signing_cert": object(), "pkcs7_signature_mechanism": "sha256_rsa",
            "md_algorithm": "sha256", "validation_path": None,
            "revocation_details": None, "error_time_horizon": None,
            "validation_time": datetime(2026,1,2,tzinfo=timezone.utc),
            "qualification_result": None,
            "timestamp": datetime(2026,1,1,tzinfo=timezone.utc),
        }
        accepted_status = SimpleNamespace(intact=True, valid=True, trusted=True, timestamp=mock_status["timestamp"])
        with (
            patch("asn1crypto.x509.Certificate.load",return_value=object()),
            patch("pyhanko_certvalidator.ValidationContext") as context,
            patch("pyhanko.sign.validation.generic_cms.validate_tst_signed_data",new=AsyncMock(return_value=mock_status)) as validator,
            patch("pyhanko.sign.validation.status.TimestampSignatureStatus",return_value=accepted_status) as status_factory,
        ):
            r = await validate_rfc3161_timestamp(token_der=self.token(), expected_imprint=b"z"*32,
                trusted_roots_der=[b"synthetic-root"], validation_time=datetime(2026,1,2,tzinfo=timezone.utc),
                archived_crls=[b"crl"], archived_ocsps=[b"ocsp"])
        self.assertEqual(r.status,"timestamp_validated",r.detail)
        self.assertEqual(r.tsa_serial_number,7)
        self.assertEqual(r.tsa_policy_oid,"1.2.3")
        context.assert_called_once()
        self.assertFalse(context.call_args.kwargs["allow_fetching"])
        self.assertIsNotNone(context.call_args.kwargs["revinfo_policy"])
        validator.assert_awaited_once()
        digest_provider = validator.await_args.kwargs["expected_tst_imprint"]
        self.assertTrue(callable(digest_provider))
        self.assertEqual(digest_provider("sha256"),b"z"*32)
        with self.assertRaises(ValueError):
            digest_provider("sha1")
        status_factory.assert_called_once_with(**mock_status)

    async def test_rejects_unaccepted_validator_status(self):
        mock_status = {
            "intact": False, "valid": False, "trust_problem_indic": None,
            "signing_cert": object(), "pkcs7_signature_mechanism": "sha256_rsa",
            "md_algorithm": "sha256", "validation_path": None,
            "revocation_details": None, "error_time_horizon": None,
            "validation_time": datetime(2026,1,2,tzinfo=timezone.utc),
            "qualification_result": None,
            "timestamp": datetime(2026,1,1,tzinfo=timezone.utc),
        }
        rejected_status = SimpleNamespace(intact=False, valid=False, trusted=False, timestamp=mock_status["timestamp"])
        with (
            patch("asn1crypto.x509.Certificate.load",return_value=object()),
            patch("pyhanko_certvalidator.ValidationContext"),
            patch("pyhanko.sign.validation.generic_cms.validate_tst_signed_data",new=AsyncMock(return_value=mock_status)),
            patch("pyhanko.sign.validation.status.TimestampSignatureStatus",return_value=rejected_status),
        ):
            r = await validate_rfc3161_timestamp(token_der=self.token(), expected_imprint=b"x"*32,
                trusted_roots_der=[b"synthetic-root"], validation_time=datetime(2026,1,2,tzinfo=timezone.utc))
        self.assertEqual(r.status,"timestamp_validation_failed")

    async def test_rejects_empty_expected_imprint(self):
        r = await validate_rfc3161_timestamp(token_der=self.token(), expected_imprint=b"",
            trusted_roots_der=[b"root"], validation_time=datetime.now(timezone.utc))
        self.assertEqual(r.status,"invalid_expected_imprint")


if __name__ == "__main__":
    unittest.main()
