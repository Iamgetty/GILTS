"""CPIE-027: witnessed schedule commitments and coordinator equivocation detection."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
from collections.abc import Mapping, Sequence
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .cpie026 import ObservationSchedule, verify_observation_schedule

_SCHEDULE_DOMAIN=b"GILTS-CPIE-027-SCHEDULE-COMMITMENT-v1\x00"
_ENVELOPE_DOMAIN=b"GILTS-CPIE-027-ENVELOPE-SIGNATURE-v1\x00"
_WITNESS_DOMAIN=b"GILTS-CPIE-027-WITNESS-RECEIPT-v1\x00"

@dataclass(frozen=True)
class WitnessProfile:
    witness_id:str
    organization_domain:str
    infrastructure_domain:str
@dataclass(frozen=True)
class ScheduleEnvelope:
    schedule:ObservationSchedule
    coordinator_id:str
    version:int
    previous_commitment_sha256:str|None
    issued_at:int
    envelope_signature_hex:str
@dataclass(frozen=True)
class ScheduleWitnessReceipt:
    schedule_id:str
    version:int
    commitment_sha256:str
    challenge:str
    coordinator_id:str
    observed_at:int
    witness_id:str
    signer_key_id:str
    signature_hex:str
@dataclass(frozen=True)
class SchedulePolicy:
    minimum_witnesses:int=2
    minimum_organizations:int=2
    minimum_infrastructure_domains:int=2
    maximum_per_organization:int|None=None
@dataclass(frozen=True)
class ScheduleDecision:
    accepted:bool
    status:str
    schedule_id:str|None
    observed_versions:tuple[int,...]
    conflicting_commitments:tuple[str,...]
    valid_witnesses:tuple[str,...]
    rejected_witnesses:tuple[str,...]
    explanation:str

def _canonical(domain:bytes,body:dict)->bytes:
    return domain+json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
def _valid_time(x): return isinstance(x,int) and not isinstance(x,bool) and x>=0
def _nonempty(x): return isinstance(x,str) and bool(x.strip())
def _schedule_body(s:ObservationSchedule)->dict:
    return {"protocol":"GILTS-CPIE-026-SCHEDULE-001","schedule_id":s.schedule_id,
        "challenge":s.challenge,"window_id":s.window_id,"expected_sources":list(s.expected_sources),
        "window_start":s.window_start,"window_end":s.window_end,"receipt_deadline":s.receipt_deadline,
        "coordinator_key_id":s.coordinator_key_id}
def _envelope_body(e:ScheduleEnvelope)->dict:
    return {"protocol":"GILTS-CPIE-027-ENVELOPE-001","schedule_id":e.schedule.schedule_id,
        "coordinator_id":e.coordinator_id,"version":e.version,
        "previous_commitment_sha256":e.previous_commitment_sha256,
        "issued_at":e.issued_at,"schedule_commitment_sha256":schedule_commitment(e.schedule)}
def schedule_commitment(schedule:ObservationSchedule)->str:
    return hashlib.sha256(_canonical(_SCHEDULE_DOMAIN,_schedule_body(schedule))).hexdigest()
def create_schedule_envelope(*,schedule:ObservationSchedule,coordinator_id:str,version:int,
    previous_commitment_sha256:str|None,issued_at:int,private_key:Ed25519PrivateKey)->ScheduleEnvelope:
    if not _nonempty(coordinator_id) or not _valid_time(version) or version<1 or not _valid_time(issued_at):
        raise ValueError("invalid envelope identity, version or time")
    if version==1 and previous_commitment_sha256 is not None: raise ValueError("initial version cannot have predecessor")
    if version>1:
        try:
            if len(bytes.fromhex(previous_commitment_sha256 or ""))!=32: raise ValueError
        except ValueError: raise ValueError("successor version requires predecessor SHA-256 commitment")
    if not isinstance(private_key,Ed25519PrivateKey): raise TypeError("expected Ed25519 private key")
    provisional=ScheduleEnvelope(schedule,coordinator_id,version,previous_commitment_sha256,issued_at,"")
    sig=private_key.sign(_canonical(_ENVELOPE_DOMAIN,_envelope_body(provisional))).hex()
    return ScheduleEnvelope(schedule,coordinator_id,version,previous_commitment_sha256,issued_at,sig)
def _verify(pub,sig,transcript):
    try: Ed25519PublicKey.from_public_bytes(pub).verify(bytes.fromhex(sig),transcript); return True
    except (InvalidSignature,TypeError,ValueError): return False
def _witness_body(r:ScheduleWitnessReceipt)->dict:
    return {"protocol":"GILTS-CPIE-027-WITNESS-001","schedule_id":r.schedule_id,"version":r.version,
        "commitment_sha256":r.commitment_sha256,"challenge":r.challenge,"coordinator_id":r.coordinator_id,
        "observed_at":r.observed_at,"witness_id":r.witness_id,"signer_key_id":r.signer_key_id}
def create_schedule_witness_receipt(*,envelope:ScheduleEnvelope,challenge:str,observed_at:int,
    witness_id:str,signer_key_id:str,private_key:Ed25519PrivateKey)->ScheduleWitnessReceipt:
    if not _nonempty(challenge) or not _nonempty(witness_id) or not _nonempty(signer_key_id) or not _valid_time(observed_at):
        raise ValueError("invalid witness receipt fields")
    r=ScheduleWitnessReceipt(envelope.schedule.schedule_id,envelope.version,
        _envelope_body(envelope)["schedule_commitment_sha256"],challenge,envelope.coordinator_id,
        observed_at,witness_id,signer_key_id,"")
    sig=private_key.sign(_canonical(_WITNESS_DOMAIN,_witness_body(r))).hex()
    return ScheduleWitnessReceipt(r.schedule_id,r.version,r.commitment_sha256,r.challenge,r.coordinator_id,
        r.observed_at,r.witness_id,r.signer_key_id,sig)
def verify_schedule_envelope(envelope:ScheduleEnvelope,coordinator_keys:Mapping[str,bytes])->bool:
    try:
        if (not _nonempty(envelope.coordinator_id) or not _valid_time(envelope.version) or envelope.version<1 or
            not _valid_time(envelope.issued_at)): return False
        if not verify_observation_schedule(envelope.schedule,
            {envelope.schedule.coordinator_key_id:coordinator_keys[envelope.schedule.coordinator_key_id]}): return False
        if envelope.version==1 and envelope.previous_commitment_sha256 is not None: return False
        if envelope.version>1 and len(bytes.fromhex(envelope.previous_commitment_sha256 or ""))!=32: return False
        key=coordinator_keys.get(envelope.schedule.coordinator_key_id)
        return key is not None and _verify(key,envelope.envelope_signature_hex,
            _canonical(_ENVELOPE_DOMAIN,_envelope_body(envelope)))
    except (AttributeError,KeyError,TypeError,ValueError): return False
def verify_schedule_witness_receipt(receipt:ScheduleWitnessReceipt,envelope:ScheduleEnvelope,
    witness_keys:Mapping[tuple[str,str],bytes],*,now:int,maximum_age_seconds:int)->bool:
    try:
        if (receipt.schedule_id!=envelope.schedule.schedule_id or receipt.version!=envelope.version or
            receipt.commitment_sha256!=_envelope_body(envelope)["schedule_commitment_sha256"] or
            receipt.coordinator_id!=envelope.coordinator_id or not _nonempty(receipt.challenge) or
            not _valid_time(receipt.observed_at) or receipt.observed_at<envelope.issued_at or receipt.observed_at>now or
            now-receipt.observed_at>maximum_age_seconds): return False
        key=witness_keys.get((receipt.witness_id,receipt.signer_key_id))
        return key is not None and _verify(key,receipt.signature_hex,_canonical(_WITNESS_DOMAIN,_witness_body(receipt)))
    except (AttributeError,TypeError,ValueError): return False
def assess_schedule_history(envelopes:Sequence[ScheduleEnvelope],receipts:Sequence[ScheduleWitnessReceipt],
    coordinator_keys:Mapping[str,bytes],witness_keys:Mapping[tuple[str,str],bytes],
    witness_profiles:Mapping[str,WitnessProfile],*,challenge:str,now:int,
    maximum_age_seconds:int,policy:SchedulePolicy=SchedulePolicy())->ScheduleDecision:
    if not _nonempty(challenge) or not _valid_time(now) or not _valid_time(maximum_age_seconds):
        raise ValueError("invalid assessment parameters")
    if not envelopes: return ScheduleDecision(False,"no_schedule_evidence",None,(),(),(),(),"No schedule envelope supplied.")
    ids={e.schedule.schedule_id for e in envelopes}
    if len(ids)!=1: return ScheduleDecision(False,"mixed_schedule_ids",None,(),(),(),(),"Multiple schedule IDs supplied.")
    sid=next(iter(ids))
    for e in envelopes:
        if not verify_schedule_envelope(e,coordinator_keys):
            return ScheduleDecision(False,"invalid_schedule_envelope",sid,(),(),(),(),"At least one envelope is invalid.")
    versions=tuple(sorted({e.version for e in envelopes}))
    by_version={}
    for e in envelopes:
        by_version.setdefault(e.version,{})[schedule_commitment(e.schedule)]=e
    for version,variants in by_version.items():
        if len(variants)>1:
            return ScheduleDecision(False,"coordinator_equivocation_detected",sid,versions,
                tuple(sorted(variants)),(),(),"Coordinator signed conflicting schedule contents at the same version; no winner is selected.")
    ordered={v:next(iter(variants.values())) for v,variants in by_version.items()}
    for version,e in ordered.items():
        if version>1 and version-1 not in ordered:
            return ScheduleDecision(False,"schedule_history_incomplete",sid,versions,(),(),(),
                "A version predecessor is absent; the supplied version chain cannot be fully checked.")
        if version>1 and version-1 in ordered:
            if e.previous_commitment_sha256!=schedule_commitment(ordered[version-1].schedule):
                return ScheduleDecision(False,"schedule_history_fork",sid,versions,(),(),(),
                    "Successor does not reference the immediately preceding supplied version.")
    unique={}; duplicate=set(); rejected=[]
    for r in receipts:
        if r.challenge!=challenge or r.schedule_id!=sid:
            rejected.append(r.witness_id); continue
        env=ordered.get(r.version)
        if env is None or not verify_schedule_witness_receipt(r,env,witness_keys,now=now,
            maximum_age_seconds=maximum_age_seconds):
            rejected.append(r.witness_id); continue
        receipt_key=(r.version,r.witness_id)
        if receipt_key in duplicate: rejected.append(r.witness_id); continue
        if receipt_key in unique:
            rejected.append(r.witness_id); unique.pop(receipt_key,None); duplicate.add(receipt_key); continue
        unique[receipt_key]=r
    latest=max(versions)
    latest_receipts={wid:r for (version,wid),r in unique.items() if version==latest}
    if not latest_receipts:
        status="insufficient_witness_diversity" if any(r.schedule_id==sid and r.version==latest for r in receipts) else "latest_schedule_not_witnessed"
        return ScheduleDecision(False,status,sid,versions,(),
            (),tuple(sorted(rejected)),"No valid fresh witness quorum exists for the highest supplied version.")
    profiles=[]
    for wid in latest_receipts:
        p=witness_profiles.get(wid)
        if p is None or p.witness_id!=wid:
            return ScheduleDecision(False,"missing_or_invalid_witness_profile",sid,versions,(),
                tuple(sorted(latest_receipts)),tuple(sorted(rejected)),"Witness profile missing or identity mismatch.")
        profiles.append(p)
    orgs={p.organization_domain for p in profiles}; infra={p.infrastructure_domain for p in profiles}
    if (len(latest_receipts)<policy.minimum_witnesses or len(orgs)<policy.minimum_organizations or
        len(infra)<policy.minimum_infrastructure_domains):
        return ScheduleDecision(False,"insufficient_witness_diversity",sid,versions,(),
            tuple(sorted(latest_receipts)),tuple(sorted(rejected)),"Witness count or declared domain diversity below policy.")
    if policy.maximum_per_organization is not None:
        counts={}
        for p in profiles: counts[p.organization_domain]=counts.get(p.organization_domain,0)+1
        if any(n>policy.maximum_per_organization for n in counts.values()):
            return ScheduleDecision(False,"organization_concentration_exceeded",sid,versions,(),
                tuple(sorted(latest_receipts)),tuple(sorted(rejected)),"Organization concentration exceeds policy.")
    if len(latest_receipts)<policy.minimum_witnesses:
        return ScheduleDecision(False,"latest_schedule_not_witnessed",sid,versions,(),
            tuple(sorted(latest_receipts)),tuple(sorted(rejected)),"Highest supplied version lacks fresh matching witness quorum.")
    return ScheduleDecision(True,"schedule_history_consistent",sid,versions,(),
        tuple(sorted(latest_receipts)),tuple(sorted(rejected)),
        "No equivocation found in supplied evidence; undisclosed conflicting schedules may exist.")
