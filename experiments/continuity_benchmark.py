"""Synthetic CPIE chain benchmark. No real identities or personal data."""
from __future__ import annotations
import json
import time
from gilts_continuity import ContinuityChain


def run(count: int = 10_000) -> dict[str, object]:
    chain = ContinuityChain.new_demo()
    start = time.perf_counter()
    for index in range(count):
        chain.append("synthetic_transition", {"counter": index})
    append_seconds = time.perf_counter() - start

    start = time.perf_counter()
    verification = chain.verify()
    verify_seconds = time.perf_counter() - start

    return {
        "records": count,
        "append_seconds": round(append_seconds, 6),
        "verify_seconds": round(verify_seconds, 6),
        "records_per_second_append": round(count / append_seconds, 2) if append_seconds else None,
        "records_per_second_verify": round(count / verify_seconds, 2) if verify_seconds else None,
        "valid": verification.valid,
        "checked_records": verification.checked_records,
        "error": verification.error,
        "measurement": "local synthetic run; hardware/environment dependent",
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
