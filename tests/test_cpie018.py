import unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.cpie018 import ArchiveArtifact, create_evidence_archive, verify_evidence_archive, compute_core_archive_commitment

class CPIE018Tests(unittest.TestCase):
 def setUp(self):
  self.key=Ed25519PrivateKey.generate()
  self.trust={"archive-key":self.key.public_key().public_bytes_raw()}
 def make(self,**overrides):
  args=dict(archive_id="archive-1",evidence_id="evidence-1",policy_id="policy-v1",created_at=2000000000,
   signer_key_id="archive-key",private_key=self.key,evidence=b"evidence",issuer_attestation=b"attestation",
   key_status_history=b"history",timestamp_token=b"timestamp",witness_bundle=b"witness")
  args.update(overrides); return create_evidence_archive(**args)
 def test_valid_archive_verifies_offline(self):
  r=verify_evidence_archive(self.make(),self.trust); self.assertEqual(r.status,"archive_integrity_verified"); self.assertEqual(len(r.verified_roles),5)
 def test_untrusted_signer(self):
  self.assertEqual(verify_evidence_archive(self.make(),{}).status,"untrusted_archive_signer")
 def test_manifest_tampering(self):
  a=self.make(); a=replace(a,manifest=replace(a.manifest,policy_id="changed"))
  self.assertEqual(verify_evidence_archive(a,self.trust).status,"invalid_archive_signature")
 def test_artifact_tampering(self):
  a=self.make(); items=list(a.artifacts); items[0]=ArchiveArtifact(items[0].role,b"tampered")
  self.assertEqual(verify_evidence_archive(replace(a,artifacts=tuple(items)),self.trust).status,"artifact_integrity_failure")
 def test_missing_required_history(self):
  a=self.make(); a=replace(a,artifacts=tuple(x for x in a.artifacts if x.role!="key_status_history"))
  r=verify_evidence_archive(a,self.trust); self.assertEqual(r.status,"missing_required_artifacts")
 def test_optional_timestamp_and_witness(self):
  a=self.make(timestamp_token=None,witness_bundle=None)
  self.assertEqual(verify_evidence_archive(a,self.trust).status,"archive_integrity_verified")
 def test_extra_artifact(self):
  a=self.make(); a=replace(a,artifacts=a.artifacts+(ArchiveArtifact("extra",b"x"),))
  self.assertEqual(verify_evidence_archive(a,self.trust).status,"artifact_integrity_failure")
 def test_duplicate_role(self):
  a=self.make(); a=replace(a,artifacts=a.artifacts+(a.artifacts[0],))
  self.assertEqual(verify_evidence_archive(a,self.trust).status,"artifact_integrity_failure")
 def test_unsupported_version(self):
  a=self.make(); a=replace(a,manifest=replace(a.manifest,version=9))
  self.assertEqual(verify_evidence_archive(a,self.trust).status,"unsupported_archive_format")
 def test_empty_id_rejected(self):
  with self.assertRaises(ValueError): self.make(archive_id=" ")
 def test_core_commitment_is_deterministic(self):
  a=self.make(timestamp_token=None,witness_bundle=None)
  self.assertEqual(compute_core_archive_commitment(a,self.trust),compute_core_archive_commitment(a,self.trust))
  self.assertEqual(len(compute_core_archive_commitment(a,self.trust)),32)
 def test_core_commitment_rejects_tampered_signature(self):
  a=self.make(timestamp_token=None,witness_bundle=None)
  changed=replace(a,signature=bytes([a.signature[0]^1])+a.signature[1:])
  with self.assertRaisesRegex(ValueError,"integrity"): compute_core_archive_commitment(changed,self.trust)
 def test_core_commitment_rejects_detached_roles_inside_manifest(self):
  a=self.make()
  with self.assertRaisesRegex(ValueError,"exactly"): compute_core_archive_commitment(a,self.trust)

if __name__=="__main__": unittest.main()
