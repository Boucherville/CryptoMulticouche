"""Binary AFKM container: header + segments + Ed25519 signature.

    header   : magic "AFKM2\\0", epoch (u32), segment count (u32), Merkle root (32)
    segments : nonce (12) | length (u32) | ciphertext+tag
    trailer  : Ed25519 signature (64) over DOMAIN | header

The signature covers the epoch, the count and the Merkle root, hence every
ciphertext byte. It is checked before anything else is parsed or derived.
"""
import io
import os
import struct
from collections.abc import Callable, Iterator
from typing import BinaryIO

from crypto import SEGMENT_SIZE, decrypt_segment, encrypt_segment
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from merkle import leaf_hash, root_from_leaf_hashes

MAGIC = b"AFKM2\x00"
_LEGACY_MAGIC = b"AFKM1\x00"  # unsigned format, refused: accepting it would be a downgrade
_HEADER = struct.Struct(">6sII32s")
SIG_LEN = 64
DOMAIN = b"AFKM-signature-v1\x00"
NONCE_LEN = 12
MAX_SEGMENT = 1 << 26  # refuse absurd lengths from an untrusted file (64 MiB)


def _finish(dst: BinaryIO, epoch: int, total: int, leaves: list[bytes], signer: Ed25519PrivateKey) -> bytes:
    """Patch the real header in, then append the signature. Returns the Merkle root."""
    mroot = root_from_leaf_hashes(leaves)
    header = _HEADER.pack(MAGIC, epoch, total, mroot)
    dst.seek(0)
    dst.write(header)
    dst.seek(0, os.SEEK_END)
    dst.write(signer.sign(DOMAIN + header))
    return mroot


def _write_segment(dst: BinaryIO, nonce: bytes, ct: bytes) -> bytes:
    dst.write(nonce + struct.pack(">I", len(ct)) + ct)
    return leaf_hash(nonce + ct)


def pack(epoch: int, segments: list[tuple[bytes, bytes]], signer: Ed25519PrivateKey) -> bytes:
    out = io.BytesIO()
    out.write(bytes(_HEADER.size))
    leaves = [_write_segment(out, nonce, ct) for nonce, ct in segments]
    _finish(out, epoch, len(segments), leaves, signer)
    return out.getvalue()


def unpack(blob: bytes, public_key: Ed25519PublicKey) -> tuple[int, list[tuple[bytes, bytes]]]:
    """Verify signature and Merkle root (no encryption key needed). Raises ValueError."""
    src = io.BytesIO(blob)
    epoch, count = verify_stream(src, public_key)
    src.seek(_HEADER.size)
    return epoch, list(_iter_segments(src, count))


# --- Streaming API: memory use is O(one segment), whatever the file size ---


def write_stream(src: BinaryIO, dst: BinaryIO, key: bytes, epoch: int, size: int,
                 signer: Ed25519PrivateKey, segment_size: int = SEGMENT_SIZE) -> bytes:
    """Encrypt `size` bytes read from `src` into `dst` (seekable) and sign. Returns the Merkle root.

    The segment count is part of the authenticated data, so it is derived from
    `size` up front; the Merkle root is only known at the end and patched into the header.
    """
    total = max(1, -(-size // segment_size))
    dst.write(bytes(_HEADER.size))
    leaves: list[bytes] = []
    for i in range(total):
        want = min(segment_size, size - i * segment_size)
        chunk = src.read(want)
        if len(chunk) != want:
            raise ValueError("Source file changed while reading")
        nonce, ct = encrypt_segment(key, i, total, chunk)
        leaves.append(_write_segment(dst, nonce, ct))
    if src.read(1):
        raise ValueError("Source file changed while reading")
    return _finish(dst, epoch, total, leaves, signer)


def _iter_segments(src: BinaryIO, count: int) -> Iterator[tuple[bytes, bytes]]:
    for _ in range(count):
        head = src.read(NONCE_LEN + 4)
        if len(head) < NONCE_LEN + 4:
            raise ValueError("Truncated AFKM container")
        (length,) = struct.unpack(">I", head[NONCE_LEN:])
        if length > MAX_SEGMENT:
            raise ValueError("Segment too large")
        ct = src.read(length)
        if len(ct) != length:
            raise ValueError("Truncated AFKM container")
        yield head[:NONCE_LEN], ct


def verify_stream(src: BinaryIO, public_key: Ed25519PublicKey) -> tuple[int, int]:
    """Pass 1 (no encryption key): signature first, then structure and Merkle root.

    Returns (epoch, count). Everything read from the header is authentic once the
    signature has been checked, which happens before any segment is read.
    """
    _, epoch, count, _ = _verify(src, public_key)
    return epoch, count


def _verify(src: BinaryIO, public_key: Ed25519PublicKey) -> tuple[bytes, int, int, bytes]:
    """verify_stream plus the verified header bytes and Merkle root (for a second pass)."""
    size = src.seek(0, os.SEEK_END)
    src.seek(0)
    header = src.read(_HEADER.size)
    magic = header[: len(MAGIC)]  # identify the format before judging the size
    if magic == _LEGACY_MAGIC:
        raise ValueError("Unsigned AFKM1 container refused (no origin authentication): re-encrypt it")
    if magic != MAGIC:
        raise ValueError("Not an AFKM container")
    if len(header) < _HEADER.size or size < _HEADER.size + SIG_LEN:
        raise ValueError("Truncated AFKM container")
    _, epoch, count, mroot = _HEADER.unpack(header)
    if count < 1:  # write_stream never emits 0; with no segment nothing would authenticate the epoch key
        raise ValueError("Invalid AFKM container: no segment")
    src.seek(size - SIG_LEN)
    signature = src.read(SIG_LEN)
    try:
        public_key.verify(signature, DOMAIN + header)
    except InvalidSignature as e:
        raise ValueError("Signature verification failed: not signed by the expected sender, or modified") from e
    src.seek(_HEADER.size)
    leaves = []
    for nc, ct in _iter_segments(src, count):
        leaves.append(leaf_hash(nc + ct))
        if len(leaves) < count and src.tell() >= size - SIG_LEN:  # the signed count promises more than the file holds
            raise ValueError("Truncated AFKM container")
    if src.tell() != size - SIG_LEN:
        raise ValueError("Trailing data in AFKM container")
    if root_from_leaf_hashes(leaves) != mroot:
        raise ValueError("Merkle verification failed")
    return header, epoch, count, mroot


def decrypt_stream(src: BinaryIO, dst: BinaryIO, public_key: Ed25519PublicKey,
                   key_for_epoch: Callable[[int], bytes]) -> None:
    """Verify signature and Merkle root first, then decrypt segment by segment.

    Raises InvalidTag if a segment fails authentication; `dst` may then hold
    partial output, so callers should write to a temporary file.
    """
    header, epoch, count, mroot = _verify(src, public_key)
    key = key_for_epoch(epoch)
    # Pass 2 re-reads the file: check again that what is decrypted is what the signature covers,
    # so a file swapped between the two passes cannot be accepted on AES-GCM alone.
    size = src.seek(0, os.SEEK_END)
    src.seek(0)
    if src.read(_HEADER.size) != header:
        raise ValueError("File changed while decrypting")
    leaves = []
    for i, (nonce, ct) in enumerate(_iter_segments(src, count)):
        leaves.append(leaf_hash(nonce + ct))
        dst.write(decrypt_segment(key, i, count, nonce, ct))
    if src.tell() != size - SIG_LEN or root_from_leaf_hashes(leaves) != mroot:
        raise ValueError("File changed while decrypting")
