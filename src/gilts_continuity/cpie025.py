"""CPIE-025: challenge-bound independent network-path observations.

The signed path domains are observer assertions. This module verifies their
integrity and compares declared overlap; it does not prove packet routing.
"""
from __future__ import annotations
from dataclasses import dataclass
import json
from collections.abc import Mapping, Sequence
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_DOMAIN = b"GILTS-CPIE-025-NETWORK-PATH-OBSERVATION-v1\x00"

@dataclass(frozen=True)
class NetworkPathObservation:
    checkpoint_ref: str
    checkpoint_root_sha256: str
    challenge: str
    observer_id: str
    ingress_domain: str
    path_domains: tuple[str, ...]
    observed_at: int
    expires_at: int
    signature_hex: str

@dataclass(frozen=True)
class NetworkPathPolicy:
    minimum_observers: int = 2
    minimum_ingress_domains: int = 2
    minimum_distinct_paths: int = 2
    maximum_shared_domains_per_pair: int = 1

@dataclass(frozen=True)
class NetworkPathDecision:
    accepted: bool
    status: str
    valid_observers: tuple[str, ...]
    rejected_observers: tuple[str, ...]
    distinct_ingress_domains: int
    distinct_path_fingerprints: int
    maximum_pairwise_shared_domains: int
    observed_path_domains: tuple[str, ...]
    explanation: str

def _transcript(item: NetworkPathObservation) -> bytes:
    text_fields = (item.checkpoint_ref, item.checkpoint_root_sha256,
        item.challenge, item.observer_id, item.ingress_domain)
    if any(not isinstance(x, str) or not x.strip() for x in text_fields):
        raise ValueError("network observation text fields must be non-empty")
    try:
        if len(bytes.fromhex(item.checkpoint_root_sha256)) != 32:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("checkpoint root must be a SHA-256 digest")
    if not isinstance(item.path_domains, tuple) or not item.path_domains:
        raise ValueError("path_domains must be a non-empty tuple")
    if any(not isinstance(x, str) or not x.strip() for x in item.path_domains):
        raise ValueError("path domains must be non-empty strings")
    if len(set(item.path_domains)) != len(item.path_domains):
        raise ValueError("path domains must not contain duplicates")
    for value in (item.observed_at, item.expires_at):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("observation times must be non-negative integers")
    if item.expires_at <= item.observed_at:
        raise ValueError("observation expiry must follow observation time")
    body = {
        "protocol": "GILTS-CPIE-025-NETWORK-PATH-001",
        "checkpoint_ref": item.checkpoint_ref,
        "checkpoint_root_sha256": item.checkpoint_root_sha256.lower(),
        "challenge": item.challenge,
        "observer_id": item.observer_id,
        "ingress_domain": item.ingress_domain,
        "path_domains": list(item.path_domains),
        "observed_at": item.observed_at,
        "expires_at": item.expires_at,
    }
    return _DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def create_network_path_observation(
    *, checkpoint_ref: str, checkpoint_root_sha256: str, challenge: str,
    observer_id: str, ingress_domain: str, path_domains: Sequence[str],
    observed_at: int, expires_at: int, private_key: Ed25519PrivateKey,
) -> NetworkPathObservation:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    unsigned = NetworkPathObservation(checkpoint_ref, checkpoint_root_sha256.lower(),
        challenge, observer_id, ingress_domain, tuple(path_domains),
        observed_at, expires_at, "")
    signature = private_key.sign(_transcript(unsigned)).hex()
    return NetworkPathObservation(unsigned.checkpoint_ref, unsigned.checkpoint_root_sha256,
        unsigned.challenge, unsigned.observer_id, unsigned.ingress_domain,
        unsigned.path_domains, unsigned.observed_at, unsigned.expires_at, signature)

def verify_network_path_observation(
    item: NetworkPathObservation, trusted_observers: Mapping[str, bytes], *,
    expected_checkpoint_ref: str, expected_checkpoint_root_sha256: str,
    expected_challenge: str, now: int,
) -> bool:
    if not isinstance(item, NetworkPathObservation):
        return False
    try:
        if (item.checkpoint_ref != expected_checkpoint_ref
            or item.checkpoint_root_sha256.lower() != expected_checkpoint_root_sha256.lower()
            or item.challenge != expected_challenge
            or item.observed_at > now or item.expires_at <= now):
            return False
        public = trusted_observers.get(item.observer_id)
        if public is None:
            return False
        Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(item.signature_hex), _transcript(item))
        return True
    except (InvalidSignature, TypeError, ValueError, AttributeError):
        return False

def assess_network_path_diversity(
    observations: Sequence[NetworkPathObservation],
    trusted_observers: Mapping[str, bytes], *,
    expected_checkpoint_ref: str, expected_checkpoint_root_sha256: str,
    expected_challenge: str, now: int,
    policy: NetworkPathPolicy = NetworkPathPolicy(),
) -> NetworkPathDecision:
    """Verify challenge-bound observations and assess declared path diversity."""
    for name in ("minimum_observers", "minimum_ingress_domains",
                 "minimum_distinct_paths", "maximum_shared_domains_per_pair"):
        value = getattr(policy, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < (0 if name == "maximum_shared_domains_per_pair" else 1):
            raise ValueError(f"invalid {name}")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ValueError("now must be a non-negative integer")
    valid: dict[str, NetworkPathObservation] = {}
    rejected: set[str] = set()
    seen: set[str] = set()
    duplicate = False
    for item in observations:
        observer = getattr(item, "observer_id", "")
        if not isinstance(observer, str) or not observer:
            rejected.add("<missing>")
            continue
        if observer in seen:
            duplicate = True
            rejected.add(observer)
            valid.pop(observer, None)
            continue
        seen.add(observer)
        if verify_network_path_observation(item, trusted_observers,
            expected_checkpoint_ref=expected_checkpoint_ref,
            expected_checkpoint_root_sha256=expected_checkpoint_root_sha256,
            expected_challenge=expected_challenge, now=now):
            valid[observer] = item
        else:
            rejected.add(observer)
    if duplicate:
        status = "duplicate_observer_id"
        accepted = False
    elif len(valid) < policy.minimum_observers:
        status, accepted = "insufficient_fresh_observation_quorum", False
    else:
        status, accepted = "observations_verified", True
    if not accepted:
        return NetworkPathDecision(False, status, tuple(sorted(valid)), tuple(sorted(rejected)),
            0, 0, 0, (), "Distinct fresh observer signatures did not meet the observation quorum or contained duplicate observer IDs.")
    values = list(valid.values())
    ingress = {x.ingress_domain for x in values}
    fingerprints = {tuple(x.path_domains) for x in values}
    paths = [set(x.path_domains) for x in values]
    overlap = max((len(paths[i] & paths[j]) for i in range(len(paths))
                   for j in range(i + 1, len(paths))), default=0)
    union = tuple(sorted(set().union(*paths)))
    if len(ingress) < policy.minimum_ingress_domains:
        status = "insufficient_ingress_diversity"
    elif len(fingerprints) < policy.minimum_distinct_paths:
        status = "insufficient_distinct_paths"
    elif overlap > policy.maximum_shared_domains_per_pair:
        status = "shared_path_dependency_detected"
    else:
        status = "declared_path_diversity_satisfied"
    accepted = status == "declared_path_diversity_satisfied"
    explanation = {
        "insufficient_ingress_diversity": "Verified observers converge on too few declared ingress domains.",
        "insufficient_distinct_paths": "Verified observers report too few distinct ordered path fingerprints.",
        "shared_path_dependency_detected": "At least one observer pair exceeds the configured shared-domain threshold.",
        "declared_path_diversity_satisfied": "Declared path diversity thresholds passed; observer claims do not prove actual packet routes or absence of an unseen network view.",
    }[status]
    return NetworkPathDecision(accepted, status, tuple(sorted(valid)), tuple(sorted(rejected)),
        len(ingress), len(fingerprints), overlap, union, explanation)
