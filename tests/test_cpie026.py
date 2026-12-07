import unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.cpie026 import create_observation_schedule,create_observation_receipt,assess_evidence_completeness

class CPIE026Tests(unittest.TestCase):
    def setUp(self):
        self.coord=Ed25519PrivateKey.generate()
        self.keys={s:Ed25519PrivateKey.generate() for s in ("lab","network","device")}
        self.schedule=create_observation_schedule(schedule_id="s1",challenge="nonce",window_id="w1",
            expected_sources=tuple(self.keys),window_start=90,window_end=100,receipt_deadline=110,
            coordinator_key_id="coord",private_key=self.coord)
        self.coords={"coord":self.coord.public_key().public_bytes_raw()}
        self.trusted={(s,"k1"):k.public_key().public_bytes_raw() for s,k in self.keys.items()}
    def receipt(self,s,outcome="evidence_observed",issued=105):
        return create_observation_receipt(schedule=self.schedule,source_id=s,outcome=outcome,issued_at=issued,
            observed_from=92,observed_to=99,signer_key_id="k1",private_key=self.keys[s],
            evidence_commitment_sha256="ab"*32 if outcome=="evidence_observed" else None)
    def assess(self,rs,now=110):
        return assess_evidence_completeness(self.schedule,rs,self.coords,self.trusted,now=now)
    def test_silence_before_deadline_is_awaiting(self):
        r=self.assess([],105); self.assertEqual(r.status,"observation_window_open"); self.assertEqual(r.awaiting_receipts,3)
    def test_silence_after_deadline_is_missing_not_no_event(self):
        r=self.assess([],111); self.assertEqual(r.status,"incomplete_evidence"); self.assertEqual(r.evidence_not_received,3); self.assertEqual(r.source_reports_no_event,0)
    def test_no_event_is_explicit_source_assertion(self):
        r=self.assess([self.receipt("lab","source_reports_no_event"),self.receipt("network"),self.receipt("device")])
        self.assertEqual(r.status,"receipts_complete"); self.assertEqual(r.source_reports_no_event,1)
    def test_unavailable_is_distinct(self):
        r=self.assess([self.receipt("lab","source_unavailable"),self.receipt("network"),self.receipt("device")])
        self.assertEqual(r.status,"source_unavailable"); self.assertEqual(r.source_unavailable,1); self.assertFalse(r.accepted)
    def test_late_receipt_preserved(self):
        r=self.assess([self.receipt("lab",issued=115),self.receipt("network"),self.receipt("device")],120)
        self.assertEqual(r.status,"complete_with_late_receipts"); self.assertEqual(r.late_receipts,1)
    def test_duplicate_receipt_fails_closed(self):
        x=self.receipt("lab"); r=self.assess([x,x,self.receipt("network"),self.receipt("device")])
        self.assertEqual(r.status,"duplicate_receipt"); self.assertFalse(r.accepted)
    def test_tampering_invalidates_signature(self):
        x=replace(self.receipt("lab"),outcome="source_reports_no_event")
        self.assertEqual(self.assess([x,self.receipt("network"),self.receipt("device")]).status,"invalid_or_unexpected_receipt")
    def test_challenge_replay_rejected(self):
        x=replace(self.receipt("lab"),challenge="old-nonce")
        self.assertEqual(self.assess([x,self.receipt("network"),self.receipt("device")]).status,"invalid_or_unexpected_receipt")
    def test_schedule_tampering_rejected(self):
        s=replace(self.schedule,expected_sources=("lab","network"))
        r=assess_evidence_completeness(s,[],self.coords,self.trusted,now=111)
        self.assertEqual(r.status,"invalid_schedule")
    def test_future_receipt_rejected(self):
        r=self.assess([self.receipt("lab",issued=130),self.receipt("network"),self.receipt("device")],120)
        self.assertEqual(r.status,"invalid_or_unexpected_receipt")
    def test_bad_commitment_rejected_at_creation(self):
        with self.assertRaises(ValueError):
            create_observation_receipt(schedule=self.schedule,source_id="lab",outcome="evidence_observed",
                issued_at=105,observed_from=92,observed_to=99,signer_key_id="k1",
                private_key=self.keys["lab"],evidence_commitment_sha256="bad")
if __name__=="__main__": unittest.main()
