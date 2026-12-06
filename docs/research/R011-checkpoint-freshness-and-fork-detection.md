# R011 — Checkpoint Freshness, Rollback and Fork Detection

**Status:** Prototype design note; security analysis and distributed testing pending.

## Research question
A valid signed history can still be stale. How can a verifier detect rollback to an earlier valid prefix, and how can multiple verifiers detect conflicting histories?

## Key distinction
Cryptographic integrity proves that a record has not been modified relative to its signature. It does not prove that the verifier has the newest valid history. A valid old prefix can be replayed.

## Proposed approach
A signer periodically signs a checkpoint containing:
- protocol identifier;
- chain size;
- latest record digest;
- enrolled public-key identifier/material.

A verifier stores its latest accepted checkpoint in a trusted location. It rejects a smaller chain size as stale and detects a different head at the same size as a fork. A larger checkpoint is accepted only after the verifier has validated the chain extension.

## Prototype implementation
The GILTS package includes a signed checkpoint and an in-memory CheckpointGuard. It demonstrates:
- signature verification against an independently trusted public key;
- stale checkpoint rejection;
- same-size conflicting-head detection;
- refusal to advance without an externally verified extension.

## Important limitations
- In-memory guard state is lost on reset; production needs durable, protected state.
- A single guard cannot detect a fork that is shown to a different verifier unless checkpoints are compared through gossip, witnesses or another coordination mechanism.
- A newer signed checkpoint alone does not prove it extends the previously accepted history. The extension proof must be validated.
- The checkpoint signer can still equivocate unless independent witnesses or consistency proofs expose the split view.
- This prototype is not a consensus algorithm and does not solve distributed trust.

## Experiment plan
Simulate stale prefixes, equal-size forks, valid extensions, invalid extensions, verifier resets and two verifiers receiving different signed heads. Measure detection rate and false acceptance. Add witness comparison in a later protocol version.

## Existing related work
RFC 9162 uses Merkle-tree consistency proofs and gossip concepts in Certificate Transparency. GILTS must compare its proposed checkpoint workflow against this established work and must not claim append-only transparency as new.
Reference: https://www.rfc-editor.org/rfc/rfc9162.html
