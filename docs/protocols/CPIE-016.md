# CPIE-016 — Independent Evidence Attestations and Coverage

**Status:** v0.1 synthetic prototype; full repository CI passed 184 tests in 7.912 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47694820940).

## Purpose

Verify signed, purpose-bound evidence attestations from independent source domains while minimizing disclosure of underlying observations. Report authenticity, freshness, category coverage and source-domain diversity separately.

## Signed transcript

The transcript binds protocol version, purpose-scoped linkage reference, evidence type, source domain, issuer/key identifiers, SHA-256 commitment, issue/expiry times, purpose context and nonce. A trust registry maps each issuer key to a public key, one source domain and permitted evidence types.

## Verification statuses

verified; malformed; linkage_scope_mismatch; context_mismatch; unknown_issuer; issuer_scope_mismatch; invalid_signature; invalid_evidence_id; not_yet_valid; expired; duplicate_delivery.

## Coverage outcomes

- insufficient_evidence_coverage
- insufficient_domain_diversity
- coverage_satisfied

Coverage satisfaction means only that supplied trusted current attestations cover requested categories and domain count. It is not proof of human identity or truth of the underlying observation.

## Privacy and trust boundaries

The common linkage reference is an explicit, purpose-scoped input from an authorized linkage process. The protocol does not infer identity matches between domains. Commitments can leak low-entropy values through guessing. Domain identifiers do not prove independent ownership. Issuer signatures prove key control and transcript integrity, not observation truth.

## Not implemented

W3C VC serialization, BBS/ZK selective disclosure, key rotation/revocation, trust-registry transparency, durable nonce replay defense, legal consent workflows, provider discovery and real-world integrations. Synthetic data only.
