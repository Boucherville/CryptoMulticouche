"""One-way key ratchet: the previous root cannot be recovered from the next."""
from crypto import derive_key


def ratchet(root: bytes) -> bytes:
    return derive_key(root, b"AFKM-ratchet")
