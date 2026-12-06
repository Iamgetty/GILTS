"""CPIE-017 signed issuer-key status history for durable evidence evaluation."""
from __future__ import annotations
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .distributed import _canonical

STATUSES = frozenset({"active", "retired", "compromised", "compromise_time_unknown"})

@dataclass(frozen=True)
class KeyStatusEvent:
    registry_id: str
    sequence: int
    issuer_id: str
    key_id: str
    status: str
    effective_at: int | None
    recorded_at: int
    previous_event_id: str | None
    signature: str
    event_id: str

@dataclass(frozen=True)
class KeyHistoryResult:
    status: str
    valid_at_signing_time: bool | None
    verified_events: tuple[str, ...]
    rejected_events: tuple[str, ...]
    explanation: str

def _event_transcript(registry_id, sequence, issuer_id, key_id, status, effective_at, recorded_at, previous_event_id):
    for name, value in (("registry_id", registry_id), ("issuer_id", issuer_id), ("key_id", key_id)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")
    if type(sequence) is not int or sequence < 1 or type(recorded_at) is not int or recorded_at < 0:
        raise ValueError("sequence and recorded_at must be non-negative integers; sequence starts at one")
    if status not in STATUSES:
        raise ValueError("unsupported key status")
    if status == "compromise_time_unknown":
        if effective_at is not None:
            raise ValueError("unknown compromise time must use effective_at=None")
    elif type(effective_at) is not int or effective_at < 0:
        raise ValueError("this status requires a non-negative effective_at")
    if previous_event_id is None:
        if sequence != 1:
            raise ValueError("the first event must have sequence one")
    else:
        try:
            if len(bytes.fromhex(previous_event_id)) != 32: raise ValueError
        except (TypeError, ValueError):
            raise ValueError("previous_event_id must be a SHA-256 event identifier") from None
    return _canonical({"protocol":"GILTS-CPIE-017-KEY-STATUS-001","registry_id":registry_id,"sequence":sequence,"issuer_id":issuer_id,"key_id":key_id,"status":status,"effective_at":effective_at,"recorded_at":recorded_at,"previous_event_id":previous_event_id})

def create_key_status_event(*, registry_id, sequence, issuer_id, key_id, status, effective_at, recorded_at, previous_event_id, private_key):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    transcript = _event_transcript(registry_id,sequence,issuer_id,key_id,status,effective_at,recorded_at,previous_event_id)
    signature = private_key.sign(transcript).hex()
    event_id = hashlib.sha256(transcript + bytes.fromhex(signature)).hexdigest()
    return KeyStatusEvent(registry_id,sequence,issuer_id,key_id,status,effective_at,recorded_at,previous_event_id,signature,event_id)

def verify_key_status_history(events: Sequence[KeyStatusEvent], registry_keys: Mapping[str, bytes], *, issuer_id: str, key_id: str, signing_time: int, provider_available: bool = True) -> KeyHistoryResult:
    """Verify a complete key event chain; signing_time must come from trusted timestamp evidence."""
    if type(signing_time) is not int or signing_time < 0:
        raise ValueError("signing_time must be a non-negative integer")
    candidates = [e for e in events if isinstance(e, KeyStatusEvent) and e.issuer_id == issuer_id and e.key_id == key_id]
    if not candidates:
        return KeyHistoryResult("insufficient_trust_history", None, (), (), "No status history was supplied for this issuer key.")
    candidates.sort(key=lambda e: e.sequence)
    verified=[]; rejected=[]; previous=None; expected=1
    registry_id=candidates[0].registry_id
    for event in candidates:
        public_bytes=registry_keys.get(event.registry_id)
        if event.registry_id != registry_id or event.sequence != expected or event.previous_event_id != previous or public_bytes is None:
            rejected.append(event.event_id); break
        try:
            transcript=_event_transcript(event.registry_id,event.sequence,event.issuer_id,event.key_id,event.status,event.effective_at,event.recorded_at,event.previous_event_id)
            signature=bytes.fromhex(event.signature)
            if len(signature)!=64: raise InvalidSignature
            Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature,transcript)
            if hashlib.sha256(transcript+signature).hexdigest()!=event.event_id: raise InvalidSignature
        except (InvalidSignature,TypeError,ValueError):
            rejected.append(event.event_id); break
        verified.append(event.event_id); previous=event.event_id; expected+=1
    if rejected or len(verified) != len(candidates):
        return KeyHistoryResult("tampered_or_incomplete_history",None,tuple(verified),tuple(rejected),"The signed status chain has a gap, fork, unknown registry key or invalid event.")
    unknown=[e for e in candidates if e.status=="compromise_time_unknown"]
    if unknown and any(e.recorded_at >= signing_time for e in unknown):
        return KeyHistoryResult("compromise_time_ambiguous",None,tuple(verified),(),"A compromise was recorded but its effective time is unknown.")
    applicable=[e for e in candidates if e.effective_at is not None and e.effective_at <= signing_time]
    if not applicable:
        return KeyHistoryResult("insufficient_trust_history",None,tuple(verified),(),"No authenticated status event establishes key status at signing time.")
    latest=max(applicable,key=lambda e:(e.effective_at,e.sequence))
    tied=[e for e in applicable if e.effective_at==latest.effective_at and e.status!=latest.status]
    if tied:
        return KeyHistoryResult("conflicting_status_history",None,tuple(verified),(),"Conflicting signed statuses share the same effective time.")
    if latest.status=="compromised":
        return KeyHistoryResult("key_compromised_at_signing_time",False,tuple(verified),(),"The trusted status history places compromise at or before signing.")
    if latest.status=="retired":
        return KeyHistoryResult("key_retired_before_signing_time",False,tuple(verified),(),"The key was retired before signing; signatures after retirement are not accepted.")
    if latest.status!="active":
        return KeyHistoryResult("insufficient_trust_history",None,tuple(verified),(),"The latest status is insufficient to establish signing-time validity.")
    status="historical_key_valid_source_unavailable" if not provider_available else "historical_key_valid_source_available"
    explanation="The authenticated history indicates active key status at signing time. This authenticates key status, not evidence truth."
    if not provider_available: explanation += " Provider unavailability does not by itself invalidate archived evidence."
    return KeyHistoryResult(status,True,tuple(verified),(),explanation)
