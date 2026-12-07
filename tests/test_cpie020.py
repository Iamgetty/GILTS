import hashlib
import unittest
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gilts_continuity.evidence import create_evidence_attestation, TrustedEvidenceIssuer
from rfc3161_fixture import create_genuine_openssl_timestamp
from gilts_continuity.cpie017 import create_key_status_event
from gilts_continuity.cpie018 import create_evidence_archive
from gilts_continuity.cpie019 import TimestampValidation
from gilts_continuity.cpie020 import (
    CompositePolicy, encode_evidence_attestation, encode_key_status_history,
    validate_composite_evidence,
)
from gilts_continuity.cpie018 import compute_core_archive_commitment
from gilts_continuity.cpie021 import create_archive_witness_attestation
from gilts_continuity.cpie022 import archive_commitment_leaf, create_archive_inclusion_proof
from gilts_continuity.merkle import tree_hash, consistency_proof
from gilts_continuity.tree_head import create_signed_tree_head


class CPIE020Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.archive_key = Ed25519PrivateKey.generate()
        self.issuer_key = Ed25519PrivateKey.generate()
        self.registry_key = Ed25519PrivateKey.generate()
        self.archive_trust = {"archive-key": self.archive_key.public_key().public_bytes_raw()}
        self.issuer_trust = {("lab-a", "lab-key"): TrustedEvidenceIssuer(
            self.issuer_key.public_key().public_bytes_raw(), "bio-lab", frozenset({"biological_lab"}))}
        self.registry_trust = {"registry": self.registry_key.public_key().public_bytes_raw()}
        self.linkage = "synthetic-link-001"
        self.context = "synthetic-purpose-001"
        self.signing_time = 1_900_000_000
        self.policy = CompositePolicy("policy-v1")
        self.evidence = b"synthetic laboratory observation"
        self.attestation = create_evidence_attestation(
            linkage_ref=self.linkage, evidence_type="biological_lab", source_domain="bio-lab",
            issuer_id="lab-a", key_id="lab-key", commitment=hashlib.sha256(self.evidence).hexdigest(),
            issued_at=self.signing_time-100, expires_at=self.signing_time+100,
            context=self.context, nonce="unique-synthetic-nonce", private_key=self.issuer_key)
        active = create_key_status_event(
            registry_id="registry", sequence=1, issuer_id="lab-a", key_id="lab-key",
            status="active", effective_at=self.signing_time-1000, recorded_at=self.signing_time-900,
            previous_event_id=None, private_key=self.registry_key)
        self.history = (active,)
        self.archive = create_evidence_archive(
            archive_id="archive-001", evidence_id="evidence-001", policy_id="policy-v1",
            created_at=self.signing_time+50, signer_key_id="archive-key", private_key=self.archive_key,
            evidence=self.evidence, issuer_attestation=encode_evidence_attestation(self.attestation),
            key_status_history=encode_key_status_history(self.history))
        self.timestamp = TimestampValidation("timestamp_validated",
            datetime.fromtimestamp(self.signing_time, timezone.utc), 7, "1.2.3", "synthetic mocked timestamp")
        self.timestamp_patch = patch("gilts_continuity.cpie020.validate_rfc3161_timestamp",
            new=AsyncMock(return_value=self.timestamp))

    async def run_valid(self, **overrides):
        args=dict(archive=self.archive, policy=self.policy, trusted_archive_keys=self.archive_trust,
            timestamp_token=b"synthetic-token", trusted_tsa_roots=[b"synthetic-root"],
            tsa_validation_time=datetime.now(timezone.utc), trusted_evidence_issuers=self.issuer_trust,
            registry_keys=self.registry_trust, expected_linkage_ref=self.linkage,
            expected_context=self.context)
        args.update(overrides)
        with self.timestamp_patch as mocked:
            report=await validate_composite_evidence(**args)
        return report, mocked

    async def test_valid_composite_report_with_mocked_timestamp(self):
        report, mocked = await self.run_valid()
        self.assertEqual(report.aggregate_status, "valid")
        self.assertEqual(report.signing_time, self.signing_time)
        self.assertEqual([x.name for x in report.components],
            ["archive", "commitment", "timestamp", "issuer_attestation", "issuer_key_history", "witness"])
        mocked.assert_awaited_once()
        self.assertEqual(mocked.await_args.kwargs["expected_imprint"], bytes.fromhex(report.commitment_sha256))

    async def test_no_timestamp_prevents_key_history_evaluation(self):
        report, _ = await self.run_valid(timestamp_token=None)
        self.assertEqual(report.aggregate_status, "untrusted_time")
        self.assertNotIn("issuer_key_history", [x.name for x in report.components])

    async def test_policy_mismatch_rejected_before_timestamp(self):
        report, mocked = await self.run_valid(policy=CompositePolicy("different-policy"))
        self.assertEqual(report.aggregate_status, "policy_rejected")
        mocked.assert_not_awaited()

    async def test_invalid_timestamp_prevents_key_history_evaluation(self):
        with patch("gilts_continuity.cpie020.validate_rfc3161_timestamp",
                   new=AsyncMock(return_value=TimestampValidation("timestamp_validation_failed", None, None, None, "bad"))):
            report=await validate_composite_evidence(
                archive=self.archive, policy=self.policy, trusted_archive_keys=self.archive_trust,
                timestamp_token=b"bad", trusted_tsa_roots=[b"root"],
                tsa_validation_time=datetime.now(timezone.utc), trusted_evidence_issuers=self.issuer_trust,
                registry_keys=self.registry_trust, expected_linkage_ref=self.linkage, expected_context=self.context)
        self.assertEqual(report.aggregate_status, "untrusted_time")
        self.assertNotIn("issuer_key_history", [x.name for x in report.components])

    async def test_tampered_evidence_detected_by_archive_integrity(self):
        from dataclasses import replace
        from gilts_continuity.cpie018 import ArchiveArtifact
        items=list(self.archive.artifacts)
        target=next(i for i,x in enumerate(items) if x.role=="evidence")
        items[target]=ArchiveArtifact("evidence", b"changed")
        changed=replace(self.archive, artifacts=tuple(items))
        report, mocked=await self.run_valid(archive=changed)
        self.assertEqual(report.aggregate_status, "invalid")
        mocked.assert_not_awaited()

    async def test_attestation_must_commit_exact_evidence_bytes(self):
        bad=create_evidence_attestation(
            linkage_ref=self.linkage, evidence_type="biological_lab", source_domain="bio-lab",
            issuer_id="lab-a", key_id="lab-key", commitment=hashlib.sha256(b"other").hexdigest(),
            issued_at=self.signing_time-100, expires_at=self.signing_time+100,
            context=self.context, nonce="other-nonce", private_key=self.issuer_key)
        from dataclasses import replace
        from gilts_continuity.cpie018 import create_evidence_archive
        archive=create_evidence_archive(archive_id="archive-002",evidence_id="evidence-002",
            policy_id="policy-v1",created_at=self.signing_time,signer_key_id="archive-key",
            private_key=self.archive_key,evidence=self.evidence,
            issuer_attestation=encode_evidence_attestation(bad),
            key_status_history=encode_key_status_history(self.history))
        report,_=await self.run_valid(archive=archive)
        self.assertEqual(report.aggregate_status,"invalid")
        self.assertIn("evidence_commitment_mismatch",[x.status for x in report.components])

    async def test_key_compromise_at_signing_time_invalidates(self):
        active=self.history[0]
        compromised=create_key_status_event(registry_id="registry",sequence=2,issuer_id="lab-a",
            key_id="lab-key",status="compromised",effective_at=self.signing_time-10,
            recorded_at=self.signing_time-5,previous_event_id=active.event_id,private_key=self.registry_key)
        from dataclasses import replace
        from gilts_continuity.cpie018 import create_evidence_archive
        archive=create_evidence_archive(archive_id="archive-003",evidence_id="evidence-003",
            policy_id="policy-v1",created_at=self.signing_time,signer_key_id="archive-key",
            private_key=self.archive_key,evidence=self.evidence,
            issuer_attestation=encode_evidence_attestation(self.attestation),
            key_status_history=encode_key_status_history((active,compromised)))
        report,_=await self.run_valid(archive=archive)
        self.assertEqual(report.aggregate_status,"invalid")
        self.assertIn("key_compromised_at_signing_time",[x.status for x in report.components])

    async def test_unknown_compromise_time_is_ambiguous(self):
        active=self.history[0]
        unknown=create_key_status_event(registry_id="registry",sequence=2,issuer_id="lab-a",
            key_id="lab-key",status="compromise_time_unknown",effective_at=None,
            recorded_at=self.signing_time-5,previous_event_id=active.event_id,private_key=self.registry_key)
        from gilts_continuity.cpie018 import create_evidence_archive
        archive=create_evidence_archive(archive_id="archive-004",evidence_id="evidence-004",
            policy_id="policy-v1",created_at=self.signing_time,signer_key_id="archive-key",
            private_key=self.archive_key,evidence=self.evidence,
            issuer_attestation=encode_evidence_attestation(self.attestation),
            key_status_history=encode_key_status_history((active,unknown)))
        report,_=await self.run_valid(archive=archive)
        self.assertEqual(report.aggregate_status,"historically_ambiguous")

    async def test_required_witness_never_accepted_without_verifier(self):
        report,_=await self.run_valid(policy=CompositePolicy("policy-v1",require_witness=True))
        self.assertEqual(report.aggregate_status,"witness_unconfirmed")

    async def test_required_cpie021_witness_quorum_integrates(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        publisher = Ed25519PrivateKey.generate()
        publisher_trust = {"publisher": publisher.public_key().public_bytes_raw()}
        witness_keys = {name: Ed25519PrivateKey.generate() for name in ("w0", "w1")}
        witness_trust = {name: key.public_key().public_bytes_raw() for name, key in witness_keys.items()}
        commitment = compute_core_archive_commitment(self.archive, self.archive_trust).hex()
        leaves = [b"prior-event", archive_commitment_leaf(commitment), b"later-event"]
        head = create_signed_tree_head(
            identity_ref="identity-001", tree_size=len(leaves), root_digest=tree_hash(leaves),
            timestamp=self.signing_time, key_id="publisher", private_key=publisher)
        inclusion = create_archive_inclusion_proof(
            commitment_sha256=commitment, leaf_index=1, tree_leaves=leaves)
        attestations = [
            create_archive_witness_attestation(
                identity_ref="identity-001", purpose_context=self.context,
                archive_commitment_sha256=commitment, challenge="fresh-challenge",
                issued_at=self.signing_time, expires_at=self.signing_time + 300,
                witness_id=name, tree_head=head, private_key=key)
            for name, key in witness_keys.items()
        ]
        report, _ = await self.run_valid(
            policy=CompositePolicy("policy-v1", require_witness=True, required_witness_quorum=2),
            witness_attestations=attestations, trusted_witnesses=witness_trust,
            trusted_publishers=publisher_trust, witness_identity_ref="identity-001",
            witness_challenge="fresh-challenge", witness_now=self.signing_time + 1,
            archive_inclusion_proof=inclusion)
        self.assertEqual(report.aggregate_status, "valid")
        self.assertEqual(report.components[-2].status, "witness_quorum_verified")
        self.assertEqual(report.components[-1].status, "archive_inclusion_verified")

    async def test_full_composite_with_genuine_timestamp_witness_and_inclusion(self):
        now = int(datetime.now(timezone.utc).timestamp())
        evidence = b"synthetic end-to-end archived laboratory evidence"
        attestation = create_evidence_attestation(
            linkage_ref=self.linkage, evidence_type="biological_lab", source_domain="bio-lab",
            issuer_id="lab-a", key_id="lab-key", commitment=hashlib.sha256(evidence).hexdigest(),
            issued_at=now - 120, expires_at=now + 3600, context=self.context,
            nonce="genuine-tsa-integration-nonce", private_key=self.issuer_key)
        active = create_key_status_event(
            registry_id="registry", sequence=1, issuer_id="lab-a", key_id="lab-key",
            status="active", effective_at=now - 600, recorded_at=now - 500,
            previous_event_id=None, private_key=self.registry_key)
        archive = create_evidence_archive(
            archive_id="archive-genuine-tsa", evidence_id="evidence-genuine-tsa",
            policy_id="policy-v1", created_at=now, signer_key_id="archive-key",
            private_key=self.archive_key, evidence=evidence,
            issuer_attestation=encode_evidence_attestation(attestation),
            key_status_history=encode_key_status_history((active,)))
        commitment = compute_core_archive_commitment(archive, self.archive_trust).hex()
        with tempfile.TemporaryDirectory() as temp:
            token, tsa_root_der, tsa_crl_der = create_genuine_openssl_timestamp(
                Path(temp), bytes.fromhex(commitment), precomputed_sha256=True)
            witness_now = int(datetime.now(timezone.utc).timestamp())
            publisher = Ed25519PrivateKey.generate()
            publisher_trust = {"publisher": publisher.public_key().public_bytes_raw()}
            witness_keys = {name: Ed25519PrivateKey.generate() for name in ("witness-a", "witness-b")}
            witness_trust = {
                name: key.public_key().public_bytes_raw()
                for name, key in witness_keys.items()
            }
            leaves = [b"prior-checkpoint-event", archive_commitment_leaf(commitment), b"later-checkpoint-event"]
            older_head = create_signed_tree_head(
                identity_ref="identity-001", tree_size=2, root_digest=tree_hash(leaves[:2]),
                timestamp=witness_now - 1, key_id="publisher", private_key=publisher)
            target_head = create_signed_tree_head(
                identity_ref="identity-001", tree_size=len(leaves), root_digest=tree_hash(leaves),
                timestamp=witness_now, key_id="publisher", private_key=publisher)
            witness_attestations = [
                create_archive_witness_attestation(
                    identity_ref="identity-001", purpose_context=self.context,
                    archive_commitment_sha256=commitment, challenge="fresh-e2e-challenge",
                    issued_at=witness_now - 1, expires_at=witness_now + 300,
                    witness_id="witness-a", tree_head=older_head, private_key=witness_keys["witness-a"]),
                create_archive_witness_attestation(
                    identity_ref="identity-001", purpose_context=self.context,
                    archive_commitment_sha256=commitment, challenge="fresh-e2e-challenge",
                    issued_at=witness_now - 1, expires_at=witness_now + 300,
                    witness_id="witness-b", tree_head=target_head, private_key=witness_keys["witness-b"]),
            ]
            inclusion = create_archive_inclusion_proof(
                commitment_sha256=commitment, leaf_index=1, tree_leaves=leaves)
            consistency = consistency_proof(2, leaves)
            consistency_proofs = {
                (2, older_head.root_digest, len(leaves), target_head.root_digest): consistency,
            }
            report = await validate_composite_evidence(
                archive=archive, policy=CompositePolicy("policy-v1", require_witness=True),
                trusted_archive_keys=self.archive_trust, timestamp_token=token,
                trusted_tsa_roots=[tsa_root_der], tsa_validation_time=datetime.now(timezone.utc),
                archived_crls=[tsa_crl_der], trusted_evidence_issuers=self.issuer_trust,
                registry_keys=self.registry_trust, expected_linkage_ref=self.linkage,
                expected_context=self.context, witness_attestations=witness_attestations,
                trusted_witnesses=witness_trust, trusted_publishers=publisher_trust,
                witness_identity_ref="identity-001", witness_challenge="fresh-e2e-challenge",
                witness_now=witness_now, archive_inclusion_proof=inclusion,
                witness_consistency_proofs=consistency_proofs,
            )
        self.assertEqual(report.aggregate_status, "valid", [(item.name, item.status, item.detail) for item in report.components])
        statuses = {item.name: item.status for item in report.components}
        self.assertEqual(statuses["timestamp"], "timestamp_validated")
        self.assertEqual(statuses["witness"], "witness_quorum_reconciled")
        self.assertEqual(statuses["archive_inclusion"], "archive_inclusion_verified")
        self.assertEqual(statuses["issuer_key_history"], "historical_key_valid_source_available")

    async def test_required_witness_quorum_without_inclusion_fails_closed(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        publisher = Ed25519PrivateKey.generate()
        publisher_trust = {"publisher": publisher.public_key().public_bytes_raw()}
        witness_keys = {name: Ed25519PrivateKey.generate() for name in ("w0", "w1")}
        witness_trust = {name: key.public_key().public_bytes_raw() for name, key in witness_keys.items()}
        commitment = compute_core_archive_commitment(self.archive, self.archive_trust).hex()
        leaves = [b"before", archive_commitment_leaf(commitment), b"after"]
        head = create_signed_tree_head(
            identity_ref="identity-001", tree_size=len(leaves), root_digest=tree_hash(leaves),
            timestamp=self.signing_time, key_id="publisher", private_key=publisher)
        attestations = [
            create_archive_witness_attestation(
                identity_ref="identity-001", purpose_context=self.context,
                archive_commitment_sha256=commitment, challenge="fresh-challenge",
                issued_at=self.signing_time, expires_at=self.signing_time + 300,
                witness_id=name, tree_head=head, private_key=key)
            for name, key in witness_keys.items()
        ]
        report, _ = await self.run_valid(
            policy=CompositePolicy("policy-v1", require_witness=True),
            witness_attestations=attestations, trusted_witnesses=witness_trust,
            trusted_publishers=publisher_trust, witness_identity_ref="identity-001",
            witness_challenge="fresh-challenge", witness_now=self.signing_time + 1)
        self.assertEqual(report.aggregate_status, "witness_unconfirmed")
        self.assertEqual(report.components[-1].status, "archive_inclusion_missing")

    async def test_required_cpie021_wrong_commitment_fails_closed(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        publisher = Ed25519PrivateKey.generate()
        publisher_trust = {"publisher": publisher.public_key().public_bytes_raw()}
        witness_keys = {name: Ed25519PrivateKey.generate() for name in ("w0", "w1")}
        witness_trust = {name: key.public_key().public_bytes_raw() for name, key in witness_keys.items()}
        head = create_signed_tree_head(
            identity_ref="identity-001", tree_size=7, root_digest="cd" * 32,
            timestamp=self.signing_time, key_id="publisher", private_key=publisher)
        attestations = [
            create_archive_witness_attestation(
                identity_ref="identity-001", purpose_context=self.context,
                archive_commitment_sha256="ef" * 32, challenge="fresh-challenge",
                issued_at=self.signing_time, expires_at=self.signing_time + 300,
                witness_id=name, tree_head=head, private_key=key)
            for name, key in witness_keys.items()
        ]
        report, _ = await self.run_valid(
            policy=CompositePolicy("policy-v1", require_witness=True),
            witness_attestations=attestations, trusted_witnesses=witness_trust,
            trusted_publishers=publisher_trust, witness_identity_ref="identity-001",
            witness_challenge="fresh-challenge", witness_now=self.signing_time + 1)
        self.assertEqual(report.aggregate_status, "witness_unconfirmed")
        self.assertEqual(report.components[-1].status, "insufficient_fresh_witness_quorum")

    async def test_wrong_scope_attestation_rejected(self):
        report,_=await self.run_valid(expected_linkage_ref="other-link")
        self.assertEqual(report.aggregate_status,"invalid")

    async def test_attestation_expired_at_timestamp(self):
        expired=create_evidence_attestation(
            linkage_ref=self.linkage,evidence_type="biological_lab",source_domain="bio-lab",
            issuer_id="lab-a",key_id="lab-key",commitment=hashlib.sha256(self.evidence).hexdigest(),
            issued_at=self.signing_time-200,expires_at=self.signing_time-1,
            context=self.context,nonce="expired-nonce",private_key=self.issuer_key)
        from gilts_continuity.cpie018 import create_evidence_archive
        archive=create_evidence_archive(archive_id="archive-005",evidence_id="evidence-005",
            policy_id="policy-v1",created_at=self.signing_time,signer_key_id="archive-key",
            private_key=self.archive_key,evidence=self.evidence,
            issuer_attestation=encode_evidence_attestation(expired),
            key_status_history=encode_key_status_history(self.history))
        report,_=await self.run_valid(archive=archive)
        self.assertEqual(report.aggregate_status,"incomplete")


if __name__ == "__main__":
    unittest.main()
