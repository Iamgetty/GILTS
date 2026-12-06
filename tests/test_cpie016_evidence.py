import hashlib, unittest
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gilts_continuity.evidence import TrustedEvidenceIssuer, create_evidence_attestation, verify_evidence_attestation, assess_independent_evidence

class CPIE016EvidenceTests(unittest.TestCase):
 def setUp(self):
  self.keys={n:Ed25519PrivateKey.generate() for n in ("lab","carrier","device")}
  self.trust={
   ("lab","k1"):TrustedEvidenceIssuer(self.keys["lab"].public_key().public_bytes_raw(),"bio-lab",frozenset({"biological_lab"})),
   ("carrier","k1"):TrustedEvidenceIssuer(self.keys["carrier"].public_key().public_bytes_raw(),"telecom",frozenset({"communication"})),
   ("device","k1"):TrustedEvidenceIssuer(self.keys["device"].public_key().public_bytes_raw(),"device-vendor",frozenset({"device_interaction"}))}
  self.link="consented-linkage-ref-7"; self.context="synthetic-demo-2026"; self.now=2_000_000_000
 def issue(self,issuer,kind,domain,value="synthetic-observation",**overrides):
  args=dict(linkage_ref=self.link,evidence_type=kind,source_domain=domain,issuer_id=issuer,key_id="k1",commitment=hashlib.sha256(value.encode()).hexdigest(),issued_at=self.now-100,expires_at=self.now+100,context=self.context,nonce=f"nonce-{issuer}-{kind}",private_key=self.keys[issuer]); args.update(overrides)
  return create_evidence_attestation(**args)
 def verify(self,item,**kw):
  return verify_evidence_attestation(item,self.trust,expected_linkage_ref=kw.get("link",self.link),expected_context=kw.get("context",self.context),now=self.now)
 def assess(self,items,required,domains=1):
  return assess_independent_evidence(items,self.trust,expected_linkage_ref=self.link,expected_context=self.context,required_types=required,minimum_independent_domains=domains,now=self.now)
 def test_valid_independent_sources_cover_required_types(self):
  items=[self.issue("lab","biological_lab","bio-lab"),self.issue("carrier","communication","telecom"),self.issue("device","device_interaction","device-vendor")]
  r=self.assess(items,{"biological_lab","communication","device_interaction"},3); self.assertEqual(r.status,"coverage_satisfied"); self.assertEqual(len(r.independent_domains),3)
 def test_missing_evidence_is_not_assumed(self):
  r=self.assess([self.issue("lab","biological_lab","bio-lab")],{"biological_lab","location"}); self.assertEqual(r.status,"insufficient_evidence_coverage"); self.assertEqual(r.missing_types,("location",))
 def test_expired_evidence(self):
  self.assertEqual(self.verify(self.issue("lab","biological_lab","bio-lab",expires_at=self.now)),"expired")
 def test_future_evidence(self):
  self.assertEqual(self.verify(self.issue("lab","biological_lab","bio-lab",issued_at=self.now+1)),"not_yet_valid")
 def test_linkage_scope_mismatch(self):
  self.assertEqual(self.verify(self.issue("lab","biological_lab","bio-lab"),link="other"),"linkage_scope_mismatch")
 def test_context_mismatch(self):
  self.assertEqual(self.verify(self.issue("lab","biological_lab","bio-lab"),context="other"),"context_mismatch")
 def test_issuer_cannot_claim_another_domain(self):
  self.assertEqual(self.verify(self.issue("lab","biological_lab","telecom")),"issuer_scope_mismatch")
 def test_unknown_issuer(self):
  item=self.issue("lab","biological_lab","bio-lab")
  self.assertEqual(verify_evidence_attestation(item,{},expected_linkage_ref=self.link,expected_context=self.context,now=self.now),"unknown_issuer")
 def test_tampering_is_rejected(self):
  item=self.issue("lab","biological_lab","bio-lab")
  self.assertEqual(self.verify(replace(item,commitment="0"*64)),"invalid_signature")
 def test_duplicate_delivery_counts_once(self):
  item=self.issue("lab","biological_lab","bio-lab"); r=self.assess([item,item],{"biological_lab"},2)
  self.assertEqual(r.status,"insufficient_domain_diversity"); self.assertEqual([x.status for x in r.checks],["verified","duplicate_delivery"])
 def test_one_provider_cannot_fake_domain_diversity(self):
  k=self.keys["lab"]; trust={("lab","k1"):TrustedEvidenceIssuer(k.public_key().public_bytes_raw(),"one-provider",frozenset({"biological_lab","location"}))}
  a=self.issue("lab","biological_lab","one-provider"); b=self.issue("lab","location","one-provider")
  r=assess_independent_evidence([a,b],trust,expected_linkage_ref=self.link,expected_context=self.context,required_types={"biological_lab","location"},minimum_independent_domains=2,now=self.now)
  self.assertEqual(r.status,"insufficient_domain_diversity")
 def test_unrelated_linkage_tokens_are_not_merged(self):
  a=self.issue("lab","biological_lab","bio-lab"); b=self.issue("carrier","communication","telecom",linkage_ref="other")
  self.assertEqual(self.assess([a,b],{"biological_lab","communication"}).status,"insufficient_evidence_coverage")
 def test_invalid_time_order(self):
  with self.assertRaises(ValueError): self.issue("lab","biological_lab","bio-lab",expires_at=self.now-200)

if __name__=="__main__": unittest.main()
