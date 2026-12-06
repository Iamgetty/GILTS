"""CPIE-026 signed observation schedules and completeness assessment."""
from __future__ import annotations
from dataclasses import dataclass
import json
from collections.abc import Mapping, Sequence
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
_SD=b"GILTS-CPIE-026-SCHEDULE-v1\\x00"
_RD=b"GILTS-CPIE-026-RECEIPT-v1\\x00"

@dataclass(frozen=True)
class ObservationSchedule:
    schedule_id:str; challenge:str; window_id:str; expected_sources:tuple[str,...]
    window_start:int; window_end:int; receipt_deadline:int; coordinator_key_id:str; signature_hex:str
@dataclass(frozen=True)
class ObservationReceipt:
    schedule_id:str; challenge:str; window_id:str; source_id:str; outcome:str
    issued_at:int; observed_from:int; observed_to:int; evidence_commitment_sha256:str|None
    signer_key_id:str; signature_hex:str
@dataclass(frozen=True)
class SourceAssessment:
    source_id:str; status:str; receipt_late:bool; detail:str
@dataclass(frozen=True)
class CompletenessDecision:
    accepted:bool; status:str; sources:tuple[SourceAssessment,...]
    evidence_received:int; source_reports_no_event:int; source_unavailable:int
    evidence_not_received:int; awaiting_receipts:int; late_receipts:int; explanation:str

def _json(domain:bytes, body:dict)->bytes:
    return domain+json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def _time(x)->bool: return isinstance(x,int) and not isinstance(x,bool) and x>=0
def _text(x)->bool: return isinstance(x,str) and bool(x.strip())
def _schedule_body(s):
    return {"protocol":"CPIE-026-SCHEDULE-001","schedule_id":s.schedule_id,"challenge":s.challenge,
        "window_id":s.window_id,"expected_sources":list(s.expected_sources),"window_start":s.window_start,
        "window_end":s.window_end,"receipt_deadline":s.receipt_deadline,"coordinator_key_id":s.coordinator_key_id}
def _validate_schedule(s):
    if not all(_text(x) for x in (s.schedule_id,s.challenge,s.window_id,s.coordinator_key_id)):
        raise ValueError("empty schedule field")
    if not isinstance(s.expected_sources,tuple) or not s.expected_sources or any(not _text(x) for x in s.expected_sources):
        raise ValueError("invalid expected source set")
    if len(set(s.expected_sources))!=len(s.expected_sources): raise ValueError("duplicate expected source")
    if not all(_time(x) for x in (s.window_start,s.window_end,s.receipt_deadline)) or not s.window_start<s.window_end<=s.receipt_deadline:
        raise ValueError("invalid schedule times")
def create_observation_schedule(*,schedule_id:str,challenge:str,window_id:str,expected_sources:Sequence[str],
    window_start:int,window_end:int,receipt_deadline:int,coordinator_key_id:str,private_key:Ed25519PrivateKey):
    if not isinstance(private_key,Ed25519PrivateKey): raise TypeError("expected Ed25519 private key")
    s=ObservationSchedule(schedule_id,challenge,window_id,tuple(expected_sources),window_start,window_end,
        receipt_deadline,coordinator_key_id,"")
    _validate_schedule(s)
    sig=private_key.sign(_json(_SD,_schedule_body(s))).hex()
    return ObservationSchedule(s.schedule_id,s.challenge,s.window_id,s.expected_sources,s.window_start,
        s.window_end,s.receipt_deadline,s.coordinator_key_id,sig)
def _receipt_body(r):
    return {"protocol":"CPIE-026-RECEIPT-001","schedule_id":r.schedule_id,"challenge":r.challenge,
        "window_id":r.window_id,"source_id":r.source_id,"outcome":r.outcome,"issued_at":r.issued_at,
        "observed_from":r.observed_from,"observed_to":r.observed_to,
        "evidence_commitment_sha256":r.evidence_commitment_sha256,"signer_key_id":r.signer_key_id}
def create_observation_receipt(*,schedule:ObservationSchedule,source_id:str,outcome:str,issued_at:int,
    observed_from:int,observed_to:int,signer_key_id:str,private_key:Ed25519PrivateKey,
    evidence_commitment_sha256:str|None=None):
    if not isinstance(private_key,Ed25519PrivateKey): raise TypeError("expected Ed25519 private key")
    if outcome not in ("evidence_observed","source_reports_no_event","source_unavailable"): raise ValueError("invalid outcome")
    if source_id not in schedule.expected_sources: raise ValueError("source not scheduled")
    if not all(_time(x) for x in (issued_at,observed_from,observed_to)): raise ValueError("invalid receipt time")
    if not schedule.window_start<=observed_from<=observed_to<=schedule.window_end: raise ValueError("observation outside window")
    if not _text(signer_key_id): raise ValueError("empty signer key id")
    if outcome=="evidence_observed":
        try:
            if len(bytes.fromhex(evidence_commitment_sha256 or ""))!=32: raise ValueError
        except (TypeError,ValueError): raise ValueError("evidence requires SHA-256 commitment")
        evidence_commitment_sha256=evidence_commitment_sha256.lower()
    elif evidence_commitment_sha256 is not None: raise ValueError("unexpected commitment")
    r=ObservationReceipt(schedule.schedule_id,schedule.challenge,schedule.window_id,source_id,outcome,
        issued_at,observed_from,observed_to,evidence_commitment_sha256,signer_key_id,"")
    sig=private_key.sign(_json(_RD,_receipt_body(r))).hex()
    return ObservationReceipt(r.schedule_id,r.challenge,r.window_id,r.source_id,r.outcome,r.issued_at,
        r.observed_from,r.observed_to,r.evidence_commitment_sha256,r.signer_key_id,sig)
def _verify(pub,sig,msg):
    try: Ed25519PublicKey.from_public_bytes(pub).verify(bytes.fromhex(sig),msg); return True
    except (InvalidSignature,TypeError,ValueError): return False
def verify_observation_schedule(schedule:ObservationSchedule,trusted_coordinators:Mapping[str,bytes])->bool:
    try:
        _validate_schedule(schedule); key=trusted_coordinators.get(schedule.coordinator_key_id)
        return key is not None and _verify(key,schedule.signature_hex,_json(_SD,_schedule_body(schedule)))
    except (AttributeError,TypeError,ValueError): return False
def _verify_receipt(r,s,trusted,now,skew):
    try:
        if (r.schedule_id!=s.schedule_id or r.challenge!=s.challenge or r.window_id!=s.window_id or
            r.source_id not in s.expected_sources or r.outcome not in ("evidence_observed","source_reports_no_event","source_unavailable") or
            not all(_time(x) for x in (r.issued_at,r.observed_from,r.observed_to)) or
            not s.window_start<=r.observed_from<=r.observed_to<=s.window_end or
            r.issued_at<s.window_start-skew or r.issued_at>now+skew): return False
        if r.outcome=="evidence_observed":
            if len(bytes.fromhex(r.evidence_commitment_sha256 or ""))!=32: return False
        elif r.evidence_commitment_sha256 is not None: return False
        pub=trusted.get((r.source_id,r.signer_key_id))
        return pub is not None and _verify(pub,r.signature_hex,_json(_RD,_receipt_body(r)))
    except (AttributeError,TypeError,ValueError): return False
def assess_evidence_completeness(schedule:ObservationSchedule,receipts:Sequence[ObservationReceipt],
    trusted_coordinators:Mapping[str,bytes],trusted_sources:Mapping[tuple[str,str],bytes],*,now:int,clock_skew_seconds:int=0):
    if not _time(now) or not _time(clock_skew_seconds): raise ValueError("invalid evaluation time")
    if not verify_observation_schedule(schedule,trusted_coordinators):
        return CompletenessDecision(False,"invalid_schedule",(),0,0,0,0,0,0,"Schedule is invalid or coordinator is untrusted.")
    by={}; duplicates=set(); rejected=set()
    for r in receipts:
        sid=getattr(r,"source_id","")
        if sid in by or sid in duplicates: duplicates.add(sid); by.pop(sid,None); continue
        if sid not in schedule.expected_sources or not _verify_receipt(r,schedule,trusted_sources,now,clock_skew_seconds):
            rejected.add(sid); continue
        by[sid]=r
    rows=[]
    for sid in schedule.expected_sources:
        if sid in duplicates: rows.append(SourceAssessment(sid,"duplicate_receipt",False,"Multiple receipts are ambiguous.")); continue
        r=by.get(sid)
        if r is None:
            st="awaiting_receipt" if now<=schedule.receipt_deadline else "evidence_not_received"
            rows.append(SourceAssessment(sid,st,False,"No valid receipt; event occurrence is unknown.")); continue
        late=r.issued_at>schedule.receipt_deadline
        rows.append(SourceAssessment(sid,("late_" if late else "")+r.outcome,late,"Signed source assertion; not independent proof of truth."))
    def n(k): return sum(x.status==k or x.status=="late_"+k for x in rows)
    late=sum(x.receipt_late for x in rows); missing=n("awaiting_receipt")+n("evidence_not_received")
    accepted=not duplicates and not rejected and missing==0 and n("source_unavailable")==0
    if duplicates: status="duplicate_receipt"
    elif rejected: status="invalid_or_unexpected_receipt"
    elif n("awaiting_receipt"): status="observation_window_open"
    elif n("evidence_not_received"): status="incomplete_evidence"
    elif n("source_unavailable"): status="source_unavailable"
    elif late: status="complete_with_late_receipts"
    else: status="receipts_complete"
    return CompletenessDecision(accepted,status,tuple(rows),n("evidence_observed"),n("source_reports_no_event"),
        n("source_unavailable"),n("evidence_not_received"),n("awaiting_receipt"),late,
        "Missing receipts mean evidence not received, never proof of no event. Source no-event and unavailable reports are distinct, unverified assertions.")
