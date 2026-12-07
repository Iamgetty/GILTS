# CPIE-027 — Independent Schedule Verification and Coordinator Equivocation Detection

**Version:** 0.1 research protocol  
**Status:** Synthetic prototype; not production-ready.

## Security objective
Detect conflicting coordinator-signed schedule contents for the same schedule ID and version when both are in the verifier evidence set. Do not automatically select a winner.

## Schedule commitment
Compute SHA-256 over a domain-separated canonical JSON transcript containing the complete CPIE-026 schedule body: protocol ID, schedule ID, challenge, window ID, expected source list, window start/end, receipt deadline and coordinator key ID.

## Coordinator envelope
Coordinator signs an envelope binding schedule ID, coordinator ID, version, predecessor commitment, issue time and current schedule commitment. Version 1 has no predecessor. Version N>1 carries a 32-byte predecessor commitment.

## Witness receipt
Witness signs schedule ID, version, exact schedule commitment, fresh verifier challenge, coordinator ID, observation time, witness ID and signer key ID. Verifier checks enrolled witness key, challenge, age, schedule binding and signature.

## Assessment
- Multiple distinct commitments for same schedule ID/version: coordinator_equivocation_detected.
- Supplied successor whose predecessor differs from supplied prior version: schedule_history_fork.
- Highest supplied version without matching fresh witness evidence: latest_schedule_not_witnessed.
- Insufficient witness count or declared domain diversity: insufficient_witness_diversity.
- Consistent supplied evidence: schedule_history_consistent.

A consistent result means no fork was found in supplied evidence. It does not prove that no undisclosed schedule exists. No winner is chosen for conflicts.

## API
- schedule_commitment
- create_schedule_envelope
- create_schedule_witness_receipt
- verify_schedule_envelope
- verify_schedule_witness_receipt
- assess_schedule_history

## Validation
Thirteen synthetic tests cover equivocation, source-list changes, signature variants, version predecessor, witness quorum, challenge, duplicates, tampering and diversity failures.

## Limitations
No durable append-only schedule log, Merkle inclusion/consistency integration, gossip transport, global discovery, anti-eclipse or consensus. Governance profiles are declarations, not proof of independence. The expected source set may itself be incomplete. Research only.
