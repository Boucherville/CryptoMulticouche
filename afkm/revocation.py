"""Revocation of a compromised sender: an offline key replaces the signing key AND the root.

An independent Ed25519 *revocation key* is created at `init`. Its public half is
stored by the recipient; its private half must be kept OFFLINE. A revocation
certificate, signed by it, tells the recipient to trust a new signing key and to
restart the ratchet from a new root key (the old chain is compromised too:
whoever holds the current epoch key can derive every later one).

    file : magic "AFKMV1\\0\\0" (8) | revoked public key (32) | new public key (32)
           | sealed new root (u32 length + JSON blob) | signature (64)
    signed bytes : DOMAIN | everything before the signature

The new root travels sealed under a transfer password (scrypt + AES-GCM) that
must reach the recipient by another channel.
"""
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from keystore import seal, unseal

MAGIC = b"AFKMV1\x00\x00"
DOMAIN = b"AFKM-revocation-v1\x00"
SIG_LEN = 64
MAX_SEALED = 4096


def _raw(pk: Ed25519PublicKey) -> bytes:
    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw)


def make(
    rev_key: Ed25519PrivateKey,
    revoked: Ed25519PublicKey,
    new_pub: Ed25519PublicKey,
    new_root: bytes,
    transfer_password: str,
) -> bytes:
    sealed = seal(new_root, transfer_password)
    body = MAGIC + _raw(revoked) + _raw(new_pub) + struct.pack(">I", len(sealed)) + sealed
    return body + rev_key.sign(DOMAIN + body)


def open_cert(
    blob: bytes, rev_pub: Ed25519PublicKey, current: Ed25519PublicKey, transfer_password: str
) -> tuple[Ed25519PublicKey, bytes]:
    """Return (new public key, new root) or raise ValueError."""
    head = len(MAGIC) + 64 + 4
    if len(blob) < head + SIG_LEN or not blob.startswith(MAGIC):
        raise ValueError("Not an AFKM revocation certificate")
    body, sig = blob[:-SIG_LEN], blob[-SIG_LEN:]
    try:
        rev_pub.verify(sig, DOMAIN + body)
    except InvalidSignature as e:
        raise ValueError("Certificate not signed by the revocation key") from e
    revoked, new_raw = body[8:40], body[40:72]
    (n,) = struct.unpack(">I", body[72:76])
    if n > MAX_SEALED or len(body) != head + n:
        raise ValueError("Malformed revocation certificate")
    if revoked != _raw(current):
        raise ValueError("Certificate does not revoke the currently trusted sender key (already applied?)")
    root = unseal(body[76:], transfer_password)
    if len(root) != 32:
        raise ValueError("Malformed revocation certificate")
    return Ed25519PublicKey.from_public_bytes(new_raw), root
