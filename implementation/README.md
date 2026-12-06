# Continuity prototype

This milestone implements a synthetic sequence of identity-state transitions.

## Run
```bash
python -m pip install -e .
python -m gilts_continuity
python -m unittest discover -s tests -v
```

It creates a genesis record, rotates demonstration pseudonyms, links records by SHA-256 digest and authenticates each digest with HMAC-SHA256.

**Not production cryptography:** HMAC uses a shared secret. This prototype does not provide public-key verification, non-repudiation, secure key custody, distributed recovery or reviewed protocol security. It does not collect DNA, access telecom networks, locate people or identify device users. All examples are synthetic.
