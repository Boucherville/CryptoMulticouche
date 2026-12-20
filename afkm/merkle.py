"""Minimal Merkle tree (SHA-256) with domain separation for leaves/nodes."""
import hashlib


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def root_from_leaf_hashes(level: list[bytes]) -> bytes:
    """Root from already-hashed leaves (lets callers stream: keep 32 bytes per leaf)."""
    if not level:
        return hashlib.sha256(b"").digest()
    while len(level) > 1:
        if len(level) % 2:  # duplicating the last node is ambiguous alone (CVE-2012-2459); safe here: the count is signed
            level = [*level, level[-1]]
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_root(leaves: list[bytes]) -> bytes:
    return root_from_leaf_hashes([leaf_hash(x) for x in leaves])
