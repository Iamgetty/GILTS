# CPIE-017 — Archived Evidence and Historical Key-Status Evaluation

**Status:** v0.1 synthetic prototype; not production-ready.

## Goal
Separate provider availability from signing-key status and evaluate archived signatures against authenticated status history at an independently trusted signing time.

## Event transcript
Domain-separated canonical transcript binds protocol identifier, registry ID, contiguous sequence, issuer/key, status, effective time, recorded time and previous event ID. Each event is Ed25519-signed by the registry key; event ID hashes the transcript and signature.

## Verification
1. Select events for the exact issuer/key.
2. Require one registry ID, sequence from one, contiguous sequence and exact predecessor linkage.
3. Verify each registry signature and event ID.
4. Reject incomplete, tampered, untrusted or forked history.
5. Evaluate the latest applicable status at the externally trusted signing time.
6. Report provider availability separately; closure does not change historical key status.

## Outcomes
historical_key_valid_source_available; historical_key_valid_source_unavailable; key_retired_before_signing_time; key_compromised_at_signing_time; compromise_time_ambiguous; conflicting_status_history; tampered_or_incomplete_history; insufficient_trust_history.

## Trust assumptions and limitations
The registry public key and signing-time evidence must be trusted. This prototype does not implement RFC 3161 timestamp verification, TUF, W3C credential status, registry transparency or independent witness anchoring. A valid signature proves key control over bytes, not evidence truth. A registry can lie; a hash chain alone does not prove completeness or global consistency. Synthetic data only.
