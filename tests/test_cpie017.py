import unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.cpie017 import create_key_status_event, verify_key_status_history

class CPIE017Tests(unittest.TestCase):
    def setUp(self):
        self.registry=Ed25519PrivateKey.generate()
        self.keys={"registry-1":self.registry.public_key().public_bytes_raw()}
    def event(self, seq, status, effective, previous=None, recorded=None):
        return create_key_status_event(registry_id="registry-1",sequence=seq,issuer_id="lab-a",key_id="key-1",status=status,effective_at=effective,recorded_at=recorded if recorded is not None else effective or 100,previous_event_id=previous,private_key=self.registry)
    def assess(self, events, at=50, available=True):
        return verify_key_status_history(events,self.keys,issuer_id="lab-a",key_id="key-1",signing_time=at,provider_available=available)
    def test_active_key_survives_provider_closure(self):
        active=self.event(1,"active",0); result=self.assess([active],available=False)
        self.assertEqual(result.status,"historical_key_valid_source_unavailable"); self.assertTrue(result.valid_at_signing_time)
    def test_retirement_does_not_retroactively_invalidate_earlier_signature(self):
        active=self.event(1,"active",0); retired=self.event(2,"retired",80,active.event_id)
        self.assertTrue(self.assess([active,retired],50).valid_at_signing_time)
        self.assertEqual(self.assess([active,retired],90).status,"key_retired_before_signing_time")
    def test_compromise_before_signature(self):
        active=self.event(1,"active",0); bad=self.event(2,"compromised",40,active.event_id)
        self.assertEqual(self.assess([active,bad],50).status,"key_compromised_at_signing_time")
    def test_compromise_after_signature(self):
        active=self.event(1,"active",0); bad=self.event(2,"compromised",80,active.event_id)
        self.assertTrue(self.assess([active,bad],50).valid_at_signing_time)
    def test_unknown_compromise_time(self):
        active=self.event(1,"active",0); unknown=self.event(2,"compromise_time_unknown",None,active.event_id,recorded=60)
        self.assertEqual(self.assess([active,unknown],50).status,"compromise_time_ambiguous")
    def test_unknown_compromise_time_is_ambiguous_even_if_reported_before_signature(self):
        active=self.event(1,"active",0)
        unknown=self.event(2,"compromise_time_unknown",None,active.event_id,recorded=20)
        self.assertEqual(self.assess([active,unknown],50).status,"compromise_time_ambiguous")
    def test_tampered_event(self):
        active=self.event(1,"active",0); altered=replace(active,status="retired")
        self.assertEqual(self.assess([altered]).status,"tampered_or_incomplete_history")
    def test_sequence_gap(self):
        active=self.event(1,"active",0); later=self.event(3,"retired",80,active.event_id)
        self.assertEqual(self.assess([active,later]).status,"tampered_or_incomplete_history")
    def test_unknown_registry_key(self):
        active=self.event(1,"active",0)
        self.assertEqual(verify_key_status_history([active],{},issuer_id="lab-a",key_id="key-1",signing_time=50).status,"tampered_or_incomplete_history")
    def test_absent_history_is_not_assumed_active(self):
        self.assertEqual(self.assess([]).status,"insufficient_trust_history")
    def test_conflicting_status_at_same_time(self):
        active=self.event(1,"active",0); conflict=self.event(2,"retired",0,active.event_id)
        self.assertEqual(self.assess([active,conflict]).status,"conflicting_status_history")

if __name__ == "__main__": unittest.main()
