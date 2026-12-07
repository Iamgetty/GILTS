"""SQLite-backed replay guard for CPIE-007.

SQLite transactions provide durable, cross-connection atomic nonce consumption.
They do NOT make state rollback-resistant: restoring an old database snapshot can
restore previously consumed nonces. Production deployments need an independently
anchored monotonic checkpoint or trusted external state service.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from .nonce_registry import NonceReplayError
from .predicate import PredicateRequest


class SQLiteNonceRegistry:
    """Persist verifier-scoped nonce consumption across process restarts."""

    def __init__(self, database: str | Path, *, timeout_seconds: float = 10.0) -> None:
        if not isinstance(database, (str, Path)) or not str(database):
            raise ValueError("database must be a non-empty filesystem path")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive number")
        self._database = str(database)
        self._timeout = float(timeout_seconds)
        if self._database == ":memory:":
            raise ValueError("SQLiteNonceRegistry requires a durable filesystem database")
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_nonces (
                    nonce_key TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL CHECK (expires_at >= 0)
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_consumed_nonces_expiry "
                "ON consumed_nonces(expires_at)"
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self._database,
            timeout=self._timeout,
            isolation_level=None,
        )
        connection.execute(f"PRAGMA busy_timeout = {int(self._timeout * 1000)}")
        return connection

    @staticmethod
    def _key(request: PredicateRequest) -> str:
        # Reuse the established, domain-separated CPIE-006 key derivation.
        from .nonce_registry import NonceRegistry
        return NonceRegistry._key(request)

    def consume(self, request: PredicateRequest, unix_time: int) -> None:
        """Atomically persist one nonce; reject expired requests and replays."""
        if not isinstance(request, PredicateRequest):
            raise TypeError("request must be a PredicateRequest")
        if not request.is_valid_at(unix_time):
            raise ValueError("request is outside its validity window")

        key = self._key(request)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "DELETE FROM consumed_nonces WHERE expires_at <= ?",
                    (unix_time,),
                )
                try:
                    connection.execute(
                        "INSERT INTO consumed_nonces(nonce_key, expires_at) VALUES (?, ?)",
                        (key, request.expires_at),
                    )
                except sqlite3.IntegrityError as exc:
                    raise NonceReplayError("request nonce has already been consumed") from exc
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise

    def prune(self, unix_time: int) -> int:
        """Delete expired nonce records and return the number removed."""
        if isinstance(unix_time, bool) or not isinstance(unix_time, int):
            raise ValueError("unix_time must be an integer")
        with self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM consumed_nonces WHERE expires_at <= ?",
                (unix_time,),
            )
            return cursor.rowcount

    def __len__(self) -> int:
        with self._connect() as connection:
            row = connection.execute("SELECT COUNT(*) FROM consumed_nonces").fetchone()
            return int(row[0])
