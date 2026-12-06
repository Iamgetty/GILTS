import unittest
from dataclasses import replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.recovery import (
    create_recovery_approval,
    create_recovery_certificate,
    public_key_fingerprint,
    verify_recovery_certificate,
)


def raw_public(key):
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


class Cpie003RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.old = Ed25519PrivateKey.generate()
        self.new = Ed25519PrivateKey.generate()
        self.custodians = {f"C{i}": Ed25519PrivateKey.generate() for i in range(5)}
        self.trusted = {name: raw_public(key) for name, key in self.custodians.items()}
        self.identity = "SYNTHETIC-ID-003"
        self.epoch = 4
        self.previous = public_key_fingerprint(raw_public(self.old))
        self.request = "RECOVERY-REQUEST-91"
        self.issued, self.expires = 1_800_000_000, 1_800_000_600

    def build_certificate(self, custodian_names=("C0", "C1", "C2")):
        new_public = raw_public(self.new)
        approvals = tuple(
            create_recovery_approval(
                identity_ref=self.identity,
                recovery_epoch=self.epoch,
                previous_key_sha256=self.previous,
                new_public_key=new_public,
                request_id=self.request,
                issued_at=self.issued,
                expires_at=self.expires,
                custodian_id=name,
                custodian_private_key=self.custodians[name],
            )
            for name in custodian_names
        )
        return create_recovery_certificate(
            identity_ref=self.identity,
            recovery_epoch=self.epoch,
            previous_key_sha256=self.previous,
            new_public_key=new_public,
            request_id=self.request,
            issued_at=self.issued,
            expires_at=self.expires,
            approvals=approvals,
            new_private_key=self.new,
        )

    def verify(self, certificate, threshold=3, **overrides):
        args = dict(
            expected_identity_ref=self.identity,
            expected_recovery_epoch=self.epoch,
            expected_previous_key_sha256=self.previous,
            trusted_custodians=self.trusted,
            required_approvals=threshold,
            current_time=self.issued + 10,
        )
        args.update(overrides)
        return verify_recovery_certificate(certificate, **args)

    def test_threshold_recovery_succeeds_without_old_private_key(self):
        cert = self.build_certificate()
        self.assertTrue(self.verify(cert))

    def test_insufficient_custodians_fail(self):
        self.assertFalse(self.verify(self.build_certificate(("C0", "C1"))))

    def test_wrong_identity_fails(self):
        self.assertFalse(self.verify(
            self.build_certificate(), expected_identity_ref="OTHER-ID"
        ))

    def test_replayed_or_stale_recovery_epoch_fails(self):
        self.assertFalse(self.verify(
            self.build_certificate(), expected_recovery_epoch=self.epoch - 1
        ))

    def test_wrong_previous_key_commitment_fails(self):
        self.assertFalse(self.verify(
            self.build_certificate(), expected_previous_key_sha256="wrong"
        ))

    def test_expired_certificate_fails(self):
        cert = self.build_certificate()
        self.assertFalse(self.verify(cert, current_time=self.expires + 1))

    def test_duplicate_custodian_fails_closed(self):
        cert = self.build_certificate(("C0", "C1", "C0"))
        self.assertFalse(self.verify(cert, threshold=2))

    def test_new_key_proof_of_possession_is_required(self):
        cert = self.build_certificate()
        altered = replace(cert, new_key_possession_signature_b64="invalid")
        self.assertFalse(self.verify(altered))

    def test_untrusted_approvals_do_not_count(self):
        cert = self.build_certificate()
        self.assertFalse(self.verify(cert, trusted_custodians={"C0": self.trusted["C0"]}))


if __name__ == "__main__":
    unittest.main()
