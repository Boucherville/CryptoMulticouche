"""AFKM-256 core: HKDF key derivation and AES-256-GCM segment encryption."""
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_LEN = 32
NONCE_LEN = 12
SEGMENT_SIZE = 1 << 20


def generate_root_key() -> bytes:
    return os.urandom(KEY_LEN)


def derive_key(root: bytes, info: bytes, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=salt, info=info).derive(root)


def segment_key(root: bytes, index: int) -> bytes:
    """Each segment gets its own key (compartmentalisation)."""
    return derive_key(root, b"AFKM-segment" + struct.pack(">Q", index))


def _aad(index: int, total: int) -> bytes:
    # Binds the segment to its position and the segment count:
    # reordering, dropping or truncating segments breaks authentication.
    # "AFKM1" is a historical label: changing it would break existing files.
    return b"AFKM1" + struct.pack(">QQ", index, total)


def encrypt_segment(root: bytes, index: int, total: int, plaintext: bytes) -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext||tag)."""
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(segment_key(root, index)).encrypt(nonce, plaintext, _aad(index, total))
    return nonce, ct


def decrypt_segment(root: bytes, index: int, total: int, nonce: bytes, ciphertext: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag on any failure."""
    return AESGCM(segment_key(root, index)).decrypt(nonce, ciphertext, _aad(index, total))


def split_segments(data: bytes, size: int = SEGMENT_SIZE) -> list[bytes]:
    return [data[i:i + size] for i in range(0, len(data), size)] or [b""]


def encrypt_data(root: bytes, data: bytes, size: int = SEGMENT_SIZE) -> list[tuple[bytes, bytes]]:
    segs = split_segments(data, size)
    return [encrypt_segment(root, i, len(segs), s) for i, s in enumerate(segs)]


def decrypt_data(root: bytes, segments: list[tuple[bytes, bytes]]) -> bytes:
    n = len(segments)
    return b"".join(decrypt_segment(root, i, n, nc, ct) for i, (nc, ct) in enumerate(segments))
