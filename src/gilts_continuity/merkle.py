"""CPIE-009 RFC 9162-style Merkle consistency proofs.

The tree hash construction and consistency proof verifier follow RFC 9162
sections 2.1.1 and 2.1.4. This module is a research implementation, not a
complete Certificate Transparency service or a witness-gossip protocol.
"""
from __future__ import annotations

import hashlib
from collections.abc import Sequence


def _hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("leaf data must be bytes")
    return _hash(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Merkle child hashes must be 32 bytes")
    return _hash(b"\x01" + left + right)


def _largest_power_of_two_less_than(n: int) -> int:
    if n < 2:
        raise ValueError("n must be at least 2")
    return 1 << ((n - 1).bit_length() - 1)


def _mth_hashes(hashes: Sequence[bytes]) -> bytes:
    n = len(hashes)
    if n == 0:
        return _hash(b"")
    if n == 1:
        return hashes[0]
    k = _largest_power_of_two_less_than(n)
    return node_hash(_mth_hashes(hashes[:k]), _mth_hashes(hashes[k:]))


def tree_hash(leaves: Sequence[bytes]) -> str:
    """Return the RFC 9162 Merkle Tree Hash as lowercase hexadecimal."""
    return _mth_hashes([leaf_hash(item) for item in leaves]).hex()


def _subproof(m: int, hashes: Sequence[bytes], complete: bool) -> list[bytes]:
    n = len(hashes)
    if m == n:
        return [] if complete else [_mth_hashes(hashes)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        return _subproof(m, hashes[:k], complete) + [_mth_hashes(hashes[k:])]
    return _subproof(m - k, hashes[k:], False) + [_mth_hashes(hashes[:k])]


def consistency_proof(old_size: int, leaves: Sequence[bytes]) -> tuple[str, ...]:
    """Generate the minimal RFC 9162 consistency path for old_size -> len(leaves)."""
    hashes = [leaf_hash(item) for item in leaves]
    new_size = len(hashes)
    if isinstance(old_size, bool) or not isinstance(old_size, int):
        raise TypeError("old_size must be an integer")
    if old_size < 1 or old_size >= new_size:
        raise ValueError("old_size must satisfy 0 < old_size < new tree size")
    return tuple(value.hex() for value in _subproof(old_size, hashes, True))


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: str,
    new_root: str,
    proof: Sequence[str],
) -> bool:
    """Verify a consistency path between two advertised Merkle tree heads."""
    if (
        isinstance(old_size, bool) or not isinstance(old_size, int)
        or isinstance(new_size, bool) or not isinstance(new_size, int)
        or old_size < 1 or new_size <= old_size
    ):
        return False
    try:
        first_hash = bytes.fromhex(old_root)
        second_hash = bytes.fromhex(new_root)
        path = [bytes.fromhex(item) for item in proof]
        if len(first_hash) != 32 or len(second_hash) != 32:
            return False
        if any(len(item) != 32 for item in path):
            return False
        # RFC 9162: prepend the old root when old_size is a power of two.
        if old_size & (old_size - 1) == 0:
            path.insert(0, first_hash)
        if not path:
            return False
        fn, sn = old_size - 1, new_size - 1
        if fn & 1:
            while fn & 1:
                fn >>= 1
                sn >>= 1
        fr = sr = path[0]
        for item in path[1:]:
            if sn == 0:
                return False
            if (fn & 1) or fn == sn:
                fr = node_hash(item, fr)
                sr = node_hash(item, sr)
                if not (fn & 1):
                    while not (fn & 1) and fn != 0:
                        fn >>= 1
                        sn >>= 1
            else:
                sr = node_hash(sr, item)
            fn >>= 1
            sn >>= 1
        return sn == 0 and fr == first_hash and sr == second_hash
    except (TypeError, ValueError):
        return False

def _inclusion_path(index: int, hashes: Sequence[bytes]) -> list[bytes]:
    n = len(hashes)
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if index < k:
        return _inclusion_path(index, hashes[:k]) + [_mth_hashes(hashes[k:])]
    return _inclusion_path(index - k, hashes[k:]) + [_mth_hashes(hashes[:k])]


def inclusion_proof(leaf_index: int, leaves: Sequence[bytes]) -> tuple[str, ...]:
    """Generate an RFC 9162 Merkle inclusion path for one leaf."""
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
        raise TypeError("leaf_index must be an integer")
    if not leaves or leaf_index < 0 or leaf_index >= len(leaves):
        raise ValueError("leaf_index must identify a leaf in a non-empty tree")
    hashes = [leaf_hash(item) for item in leaves]
    return tuple(value.hex() for value in _inclusion_path(leaf_index, hashes))


def verify_inclusion(
    leaf: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[str],
    expected_root: str,
) -> bool:
    """Verify an RFC 9162 Merkle inclusion path against an advertised root."""
    if (
        not isinstance(leaf, bytes)
        or isinstance(leaf_index, bool) or not isinstance(leaf_index, int)
        or isinstance(tree_size, bool) or not isinstance(tree_size, int)
        or tree_size < 1 or leaf_index < 0 or leaf_index >= tree_size
    ):
        return False
    try:
        root = bytes.fromhex(expected_root)
        path = [bytes.fromhex(item) for item in proof]
        if len(root) != 32 or any(len(item) != 32 for item in path):
            return False
        fn, sn = leaf_index, tree_size - 1
        calculated = leaf_hash(leaf)
        for item in path:
            if sn == 0:
                return False
            if (fn & 1) or fn == sn:
                calculated = node_hash(item, calculated)
                if not (fn & 1):
                    while not (fn & 1) and fn != 0:
                        fn >>= 1
                        sn >>= 1
            else:
                calculated = node_hash(calculated, item)
            fn >>= 1
            sn >>= 1
        return sn == 0 and calculated == root
    except (TypeError, ValueError):
        return False
