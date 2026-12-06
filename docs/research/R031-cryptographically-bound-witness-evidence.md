# R031 — Cryptographically Bound Witness Evidence for Composite Identity Archives

**Research identifier:** R031  
**Protocol workstream:** CPIE-021  
**Status:** Full CPIE-020 integration tested with genuine RFC 3161 token and CPIE-022 inclusion; 259-test repository CI passed  
**Scope:** Synthetic witness attestations bound to portable evidence archive commitments

## Abstract

A composite evidence verifier can validate an archive, timestamp and issuer history while still lacking a cryptographically scoped witness statement. R031 investigates how an independent witness can sign an exact archive commitment together with identity scope, purpose, verifier challenge and publisher-authenticated checkpoint. The initial CPIE-021 prototype uses Ed25519 and the existing CPIE-011 signed tree-head envelope. It deliberately requires all accepted witnesses to attest the same checkpoint and refuses to infer ordering between different tree sizes.

## Research question

Can a verifier establish that a configured quorum of distinct witness keys made fresh, challenge-bound statements about the same portable archive commitment, purpose scope and authenticated checkpoint without converting quorum agreement into a claim of evidence truth or global consensus?

## Definitions

- **Core archive commitment:** the domain-separated SHA-256 commitment computed by CPIE-020 over the canonical CPIE-018 core manifest and exact archive signature.
- **Witness attestation:** a witness-key signature binding the commitment to identity/purpose scope, challenge, validity interval and publisher-signed tree head.
- **Witness quorum:** a policy-defined minimum number of distinct trusted witness identifiers with valid signatures over the same tuple.
- **Checkpoint fork:** two publisher-authenticated roots for the same identity and tree size.
- **Fresh challenge:** verifier-generated unpredictable value used to prevent replay of a previously captured witness response.

## Related work

RFC 9162 defines Merkle inclusion and consistency proofs and discusses split-view behavior in Certificate Transparency. It does not define a complete gossip protocol; its security considerations describe gossip as active research. TUF specifies threshold-signed metadata and explicit rollback/freeze checks. CPIE-021 reuses established primitives and addresses a narrower binding problem: associating a particular portable archive commitment with a witness-observed checkpoint and purpose scope.

## Hypotheses

1. A signed transcript can bind the archive commitment, identity/purpose scope, challenge, validity interval and publisher checkpoint without requiring raw evidence disclosure to witnesses.
2. Distinct trusted witness keys can be counted without allowing duplicate witness IDs to inflate quorum.
3. Requiring an identical checkpoint tuple avoids unsafe ordering assumptions when consistency evidence is absent.
4. Explicit fork and disagreement outcomes preserve contradictory views instead of selecting a winner.

## Assumptions

- Ed25519 implementations and key custody are secure.
- Witness and publisher public-key registries are configured through a trusted process.
- The verifier challenge is unpredictable and unique for each verification attempt.
- The verifier clock is sufficiently trustworthy for validity-window checks.
- Different witness identifiers do not necessarily represent independent organizations or infrastructure.
- Witness assertions are statements by key holders, not proofs that observations are true.

## Proposed model

A witness signs a domain-separated canonical transcript containing protocol ID, identity reference, purpose context, CPIE-020 archive commitment, challenge, issue/expiry times, witness ID, and the complete CPIE-011 signed tree-head tuple. The verifier validates the publisher signature and witness signature independently, checks expected scope and freshness, rejects duplicate witness IDs, and counts only valid distinct keys.

CPIE-021 v1 requires an identical tree size and root across the quorum. Same-size conflicting roots produce an authenticated-fork status. Different sizes produce a disagreement status; no larger checkpoint is automatically preferred.

## Method and implementation

Implemented:
- `src/gilts_continuity/cpie021.py`
- `tests/test_cpie021.py`
- package exports in `src/gilts_continuity/__init__.py`
- protocol description in `docs/protocols/CPIE-021.md`

The API defines typed witness attestations and bundle decisions, a domain-separated signed transcript, an attestation constructor, and a verifier with explicit witness/publisher trust maps, expected commitment/scope/challenge, verification time and quorum threshold.

## Experiment design

The synthetic test suite covers matching quorum, duplicate identities, wrong commitment, wrong purpose, stale challenge, expired/future statements, same-size root conflict, differing checkpoint sizes, bad witness signatures and unknown publisher keys.

## Security and privacy analysis

The challenge prevents straightforward replay only when generated unpredictably and used once. Expiry adds a second freshness bound but depends on verifier clock correctness. Explicit trust registries prevent unknown keys from being counted. Duplicate IDs do not add weight. Publisher signatures prevent witnesses from silently inventing tree-head content.

Residual risks include compromised witness keys, colluding witnesses, correlated infrastructure, malicious trust-registry configuration, clock manipulation, challenge reuse, metadata correlation and low-entropy commitment guessing. A quorum does not prove independent administration.

## Critical limitation

The current prototype does not include a Merkle inclusion proof linking the archive commitment to a leaf in the publisher's tree. The witness signature binds the commitment to a checkpoint as an attestation, not as a mathematical inclusion proof. A future version must specify leaf encoding and implement RFC 9162 inclusion verification before claiming tree inclusion. It also does not verify consistency between different tree sizes, perform global consensus, provide transport/discovery, or supply rollback-resistant witness storage.

## Measured results

Full repository CI passed **244 tests in 10.369 seconds**, including 12 CPIE-021 tests and two CPIE-020 integration tests: https://github.com/Iamgetty/GILTS/actions/runs/47707711763. All tests use synthetic keys and data. No real provider, DNA, telecom, device or location observations are involved.

## Conclusion

CPIE-021 provides a conservative first step for binding witness statements to portable archive commitments. Its key design choice is refusal: duplicate, stale, wrong-scope, conflicting and differently sized checkpoint statements are not converted into success. The next major technical gap is Merkle inclusion verification, followed by integrating a verified CPIE-021 result into CPIE-020 without accepting caller-supplied success flags.

## Open questions

1. What exact leaf encoding should represent the CPIE-020 commitment in a transparency tree?
2. Should witness attestation bind an inclusion proof itself, or should the verifier validate a separately transported proof?
3. What key rotation and revocation model governs witness keys?
4. How should witness independence be evaluated beyond distinct identifiers?
5. What durable, rollback-resistant state should a verifier retain?
6. How should a partitioned verifier gather enough witnesses without leaking identity/purpose metadata?

## References

- RFC 9162, *Certificate Transparency Version 2.0*: https://www.rfc-editor.org/rfc/rfc9162.html
- The Update Framework Specification: https://theupdateframework.github.io/specification/latest/
- GILTS R021/CPIE-011, R022/CPIE-012, R023/CPIE-013 and R030/CPIE-020.


## Integration result

CPIE-021 is now called by CPIE-020 when witness attestations are supplied. The composite verifier recomputes the core archive commitment and passes that exact digest, expected purpose context, explicit witness identity scope, challenge, verification time and trust registries to CPIE-021. Required quorum failures remain `witness_unconfirmed`. Integration tests confirm a valid two-witness quorum can satisfy the required layer and a wrong archive commitment cannot.


## Full-chain measured result

CPIE-021 is now exercised in a single synthetic end-to-end test alongside the strict CPIE-019 timestamp validator, archived TSA CRL, CPIE-016 issuer attestation, CPIE-017 historical key state and CPIE-022 archive inclusion proof. The test verifies two distinct synthetic witness signatures over the same publisher-authenticated checkpoint. Full repository CI passed 259 tests in 8.857 seconds (run https://github.com/Iamgetty/GILTS/actions/runs/47710299449).

The result does not prove distinct witness identifiers correspond to independent organizations, operators, or infrastructure.
