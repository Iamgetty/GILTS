import unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.cpie026 import create_observation_schedule
from gilts_continuity.cpie027 import WitnessProfile,create_schedule_envelope,create_schedule_witness_receipt,schedule_commitment,assess_schedule_history
class CPIE027Tests(unittest.TestCase):
 def setUp(self):
  self.ck=Ed25519PrivateKey.generate(); self.coordinator={"coord-key":self.ck.public_key().public_bytes_raw()}
  self.wkeys={x:Ed25519PrivateKey.generate() for x in ("w1","w2","w3")}
  self.wpub={(x,"wk"):k.public_key().public_bytes_raw() for x,k in self.wkeys.items()}
  self.profiles={x:WitnessProfile(x,"org-"+x,"infra-"+x) for x in self.wkeys}
  self.base=create_observation_schedule(schedule_id="sched",challenge="c026",window_id="win",
   expected_sources=("lab","network"),window_start=100,window_end=200,receipt_deadline=220,
   coordinator_key_id="coord-key",private_key=self.ck)
  self.e1=create_schedule_envelope(schedule=self.base,coordinator_id="coord",version=1,
   previous_commitment_sha256=None,issued_at=100,private_key=self.ck)
 def receipt(self,w,e=None,challenge="gossip-nonce"):
  e=e or self.e1
  return create_schedule_witness_receipt(envelope=e,challenge=challenge,observed_at=max(120,e.issued_at),
   witness_id=w,signer_key_id="wk",private_key=self.wkeys[w])
 def assess(self,envs,rs,now=130):
  return assess_schedule_history(envs,rs,self.coordinator,self.wpub,self.profiles,
   challenge="gossip-nonce",now=now,maximum_age_seconds=60)
 def quorum(self,e=None): return [self.receipt("w1",e),self.receipt("w2",e)]
 def test_matching_witnessed_schedule_passes(self):
  r=self.assess([self.e1],self.quorum()); self.assertEqual(r.status,"schedule_history_consistent"); self.assertTrue(r.accepted)
 def test_same_version_different_source_list_detects_equivocation(self):
  altered=create_observation_schedule(schedule_id="sched",challenge="c026",window_id="win",
   expected_sources=("lab",),window_start=100,window_end=200,receipt_deadline=220,
   coordinator_key_id="coord-key",private_key=self.ck)
  fork=create_schedule_envelope(schedule=altered,coordinator_id="coord",version=1,
   previous_commitment_sha256=None,issued_at=101,private_key=self.ck)
  r=self.assess([self.e1,fork],self.quorum()); self.assertEqual(r.status,"coordinator_equivocation_detected")
 def test_same_content_different_envelope_signature_is_not_schedule_fork(self):
  e=create_schedule_envelope(schedule=self.base,coordinator_id="coord",version=1,
   previous_commitment_sha256=None,issued_at=101,private_key=self.ck)
  self.assertEqual(self.assess([self.e1,e],self.quorum()).status,"schedule_history_consistent")
 def test_version_two_must_extend_version_one(self):
  e2=create_schedule_envelope(schedule=self.base,coordinator_id="coord",version=2,
   previous_commitment_sha256="ff"*32,issued_at=125,private_key=self.ck)
  self.assertEqual(self.assess([self.e1,e2],self.quorum(e2)).status,"schedule_history_fork")
 def test_missing_predecessor_version_fails_closed(self):
  e3=create_schedule_envelope(schedule=self.base,coordinator_id="coord",version=3,
   previous_commitment_sha256="aa"*32,issued_at=125,private_key=self.ck)
  r=self.assess([self.e1,e3],self.quorum(e3))
  self.assertEqual(r.status,"schedule_history_incomplete")
 def test_valid_version_extension(self):
  e2=create_schedule_envelope(schedule=self.base,coordinator_id="coord",version=2,
   previous_commitment_sha256=schedule_commitment(self.base),issued_at=125,private_key=self.ck)
  self.assertEqual(self.assess([self.e1,e2],self.quorum(e2)).status,"schedule_history_consistent")
 def test_latest_version_requires_witness_receipt(self):
  e2=create_schedule_envelope(schedule=self.base,coordinator_id="coord",version=2,
   previous_commitment_sha256=schedule_commitment(self.base),issued_at=125,private_key=self.ck)
  self.assertEqual(self.assess([self.e1,e2],self.quorum(self.e1)).status,"latest_schedule_not_witnessed")
 def test_receipt_before_envelope_issue_time_rejected(self):
  e2=create_schedule_envelope(schedule=self.base,coordinator_id="coord",version=2,
   previous_commitment_sha256=schedule_commitment(self.base),issued_at=125,private_key=self.ck)
  early=create_schedule_witness_receipt(envelope=e2,challenge="gossip-nonce",observed_at=120,
   witness_id="w1",signer_key_id="wk",private_key=self.wkeys["w1"])
  r=self.assess([self.e1,e2],[early,self.receipt("w2",e2)])
  self.assertEqual(r.status,"insufficient_witness_diversity")
 def test_wrong_challenge_rejected(self):
  r=self.assess([self.e1],[self.receipt("w1",challenge="stale"),self.receipt("w2",challenge="stale")])
  self.assertEqual(r.status,"insufficient_witness_diversity")
 def test_duplicate_witness_not_counted(self):
  r=self.assess([self.e1],[self.receipt("w1"),self.receipt("w1")]); self.assertEqual(r.status,"insufficient_witness_diversity")
 def test_tampered_witness_receipt_rejected(self):
  x=replace(self.receipt("w1"),commitment_sha256="00"*32)
  self.assertEqual(self.assess([self.e1],[x,self.receipt("w2")]).status,"insufficient_witness_diversity")
 def test_profile_identity_must_match(self):
  p=dict(self.profiles); p["w1"]=WitnessProfile("other","org-x","infra-x")
  r=assess_schedule_history([self.e1],self.quorum(),self.coordinator,self.wpub,p,
   challenge="gossip-nonce",now=130,maximum_age_seconds=60)
  self.assertEqual(r.status,"missing_or_invalid_witness_profile")
 def test_same_organization_fails_diversity(self):
  p={x:WitnessProfile(x,"same-org","infra-"+x) for x in self.wkeys}
  r=assess_schedule_history([self.e1],self.quorum(),self.coordinator,self.wpub,p,
   challenge="gossip-nonce",now=130,maximum_age_seconds=60)
  self.assertEqual(r.status,"insufficient_witness_diversity")
 def test_invalid_envelope_rejected(self):
  self.assertEqual(self.assess([replace(self.e1,coordinator_id="attacker")],[]).status,"invalid_schedule_envelope")
 def test_no_schedule_evidence(self): self.assertEqual(self.assess([],[]).status,"no_schedule_evidence")
if __name__=="__main__": unittest.main()
