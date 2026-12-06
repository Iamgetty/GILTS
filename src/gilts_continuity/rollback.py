"""CPIE-012: challenge-bound external witness floors for rollback detection.

SQLite is used only as a prototype persistence layer. Restoring a witness
database snapshot can roll back that witness; independence and quorum policy
are explicit trust assumptions, not cryptographic guarantees.
"""
from __future__ import annotations

from dataclasses import dataclass\nfrom contextlib import closing
import base64
import json
import sqlite3
from pathlib import Path
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .distributed import _canonical


@dataclass(frozen=True)
class WitnessFloorReceipt:
    identity_ref: str
    checkpoint_size: int
    head_digest: str
    generation: int
    challenge: str
    witness_id: str
    signature_b64: str


@dataclass(frozen=True)
class FloorQuorumDecision:
    accepted: bool
    status: str
    checkpoint_size: int | None
    head_digest: str | None
    valid_witnesses: tuple[str, ...]


def _floor_payload(
    identity_ref: str, checkpoint_size: int, head_digest: str,
    generation: int, challenge: str, witness_id: str,
) -> bytes:
    return _canonical({
        "protocol": "CPIE-012-WITNESS-FLOOR-001",
        "identity_ref": identity_ref,
        "checkpoint_size": checkpoint_size,
        "head_digest": head_digest,
        "generation": generation,
        "challenge": challenge,
        "witness_id": witness_id,
    })


class WitnessFloorStore:
    """A single witness's SQLite-backed monotonic checkpoint floor."""

    def __init__(
        self, database: str | Path, witness_id: str,
        private_key: Ed25519PrivateKey,
    ) -> None:
        if not witness_id:
            raise ValueError("witness_id is required")
        self.database = str(database)
        self.witness_id = witness_id
        self.private_key = private_key
        with closing(self._connect()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS witness_floors (
                    identity_ref TEXT PRIMARY KEY,
                    checkpoint_size INTEGER NOT NULL,
                    head_digest TEXT NOT NULL,
                    generation INTEGER NOT NULL
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout = 10000")
        return db

    def advance(
        self, identity_ref: str, checkpoint_size: int, head_digest: str,
        *, consistency_verified: bool,
    ) -> str:
        """Advance a witness floor only after caller verifies history continuity."""
        if not identity_ref or not head_digest or checkpoint_size < 0:
            raise ValueError("valid identity, non-negative size and head are required")
        if not consistency_verified:
            return "consistency_not_verified"
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT checkpoint_size, head_digest, generation "
                "FROM witness_floors WHERE identity_ref = ?",
                (identity_ref,),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO witness_floors VALUES (?, ?, ?, ?)",
                    (identity_ref, checkpoint_size, head_digest, 1),
                )
                db.execute("COMMIT")
                return "initialized"
            size, root, generation = row
            if checkpoint_size < size:
                db.execute("ROLLBACK")
                return "stale_checkpoint"
            if checkpoint_size == size:
                if head_digest != root:
                    db.execute("ROLLBACK")
                    return "fork_detected"
                db.execute("COMMIT")
                return "unchanged"
            db.execute(
                "UPDATE witness_floors SET checkpoint_size=?, head_digest=?, generation=? "
                "WHERE identity_ref=?",
                (checkpoint_size, head_digest, generation + 1, identity_ref),
            )
            db.execute("COMMIT")
            return "advanced"

    def challenge(self, identity_ref: str, challenge: str) -> WitnessFloorReceipt | None:
        """Return a fresh signed statement bound to the caller's challenge."""
        if not identity_ref or not challenge:
            raise ValueError("identity_ref and challenge are required")
        with self._connect() as db:
            row = db.execute(
                "SELECT checkpoint_size, head_digest, generation "
                "FROM witness_floors WHERE identity_ref = ?",
                (identity_ref,),
            ).fetchone()
        if row is None:
            return None
        size, root, generation = row
        payload = _floor_payload(
            identity_ref, size, root, generation, challenge, self.witness_id,
        )
        return WitnessFloorReceipt(
            identity_ref, size, root, generation, challenge, self.witness_id,
            base64.b64encode(self.private_key.sign(payload)).decode("ascii"),
        )


def verify_floor_quorum(
    receipts: list[WitnessFloorReceipt],
    trusted_witnesses: Mapping[str, bytes],
    *, expected_identity_ref: str,
    expected_challenge: str,
    required_quorum: int,
    local_size: int,
    local_head_digest: str,
) -> FloorQuorumDecision:
    """Require a fresh quorum agreement and compare it to verifier-local state."""
    if required_quorum < 1:
        raise ValueError("required_quorum must be positive")
    valid: dict[str, WitnessFloorReceipt] = {}
    seen: set[str] = set()
    for receipt in receipts:
        wid = receipt.witness_id
        if wid in seen:
            continue
        seen.add(wid)
        public = trusted_witnesses.get(wid)
        if public is None:
            continue
        if (
            receipt.identity_ref != expected_identity_ref
            or receipt.challenge != expected_challenge
            or receipt.checkpoint_size < 0
            or receipt.generation < 1
        ):
            continue
        try:
            signature = base64.b64decode(receipt.signature_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(public).verify(
                signature,
                _floor_payload(
                    receipt.identity_ref, receipt.checkpoint_size,
                    receipt.head_digest, receipt.generation,
                    receipt.challenge, receipt.witness_id,
                ),
            )
            valid[wid] = receipt
        except (InvalidSignature, ValueError, TypeError):
            continue

    groups: dict[tuple[int, str, int], list[str]] = {}
    for wid, receipt in valid.items():
        key = (receipt.checkpoint_size, receipt.head_digest, receipt.generation)
        groups.setdefault(key, []).append(wid)
    quorum = [
        (key, names) for key, names in groups.items()
        if len(names) >= required_quorum
    ]
    if not quorum:
        return FloorQuorumDecision(
            False, "insufficient_matching_fresh_witness_quorum",
            None, None, tuple(sorted(valid)),
        )
    # A quorum must identify one unique floor. Conflicting quorums are unsafe.
    if len(quorum) != 1:
        return FloorQuorumDecision(
            False, "conflicting_witness_floor_quorums",
            None, None, tuple(sorted(valid)),
        )
    (floor_size, floor_head, _generation), names = quorum[0]
    if floor_size > local_size:
        return FloorQuorumDecision(
            False, "local_state_rollback_suspected",
            floor_size, floor_head, tuple(sorted(names)),
        )
    if floor_size < local_size:
        return FloorQuorumDecision(
            False, "witness_floor_behind_local_state",
            floor_size, floor_head, tuple(sorted(names)),
        )
    if floor_head != local_head_digest:
        return FloorQuorumDecision(
            False, "same_size_checkpoint_conflict",
            floor_size, floor_head, tuple(sorted(names)),
        )
    return FloorQuorumDecision(
        True, "trusted_floor_matches", floor_size, floor_head,
        tuple(sorted(names)),
    )
