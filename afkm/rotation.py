"""Signing-key rotation: the current key vouches for its successor.

    file : magic "AFKMR1\\0\\0" (8) | new public key (32) | Ed25519 signature (64)
    signed bytes : DOMAIN | old public key (32) | new public key (32)

The recipient accepts it only if the signature verifies under the public key it
already trusts. This covers planned rotation. It is NOT revocation: whoever holds
the old private key can still sign a rotation to a key of their choosing.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAGIC = b"AFKMR1\x00\x00"
DOMAIN = b"AFKM-rotation-v1\x00"
# The same mechanism rotates the revocation key, under distinct tags so that a
# signing-key rotation can never be replayed as a revocation-key rotation.
REV_MAGIC = b"AFKMR2\x00\x00"
REV_DOMAIN = b"AFKM-revocation-key-rotation-v1\x00"
SIG_LEN = 64
SIZE = len(MAGIC) + 32 + SIG_LEN


def _raw(pk: Ed25519PublicKey) -> bytes:
    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw)


def make(old: Ed25519PrivateKey, new_pub: Ed25519PublicKey, *, revocation: bool = False) -> bytes:
    magic, domain = (REV_MAGIC, REV_DOMAIN) if revocation else (MAGIC, DOMAIN)
    new_raw = _raw(new_pub)
    return magic + new_raw + old.sign(domain + _raw(old.public_key()) + new_raw)


def verify(blob: bytes, trusted: Ed25519PublicKey, *, revocation: bool = False) -> Ed25519PublicKey:
    """Return the new public key, or raise ValueError."""
    magic, domain = (REV_MAGIC, REV_DOMAIN) if revocation else (MAGIC, DOMAIN)
    if len(blob) != SIZE or not blob.startswith(magic):
        raise ValueError("Not an AFKM key-rotation file")
    new_raw, sig = blob[len(magic) : len(magic) + 32], blob[len(magic) + 32 :]
    try:
        trusted.verify(sig, domain + _raw(trusted) + new_raw)
    except InvalidSignature as e:
        raise ValueError("Rotation not signed by the currently trusted key") from e
    return Ed25519PublicKey.from_public_bytes(new_raw)
