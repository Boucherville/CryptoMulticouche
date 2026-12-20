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
SIG_LEN = 64
SIZE = len(MAGIC) + 32 + SIG_LEN


def _raw(pk: Ed25519PublicKey) -> bytes:
    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw)


def make(old: Ed25519PrivateKey, new_pub: Ed25519PublicKey) -> bytes:
    new_raw = _raw(new_pub)
    return MAGIC + new_raw + old.sign(DOMAIN + _raw(old.public_key()) + new_raw)


def verify(blob: bytes, trusted: Ed25519PublicKey) -> Ed25519PublicKey:
    """Return the new public key, or raise ValueError."""
    if len(blob) != SIZE or not blob.startswith(MAGIC):
        raise ValueError("Not an AFKM key-rotation file")
    new_raw, sig = blob[len(MAGIC) : len(MAGIC) + 32], blob[len(MAGIC) + 32 :]
    try:
        trusted.verify(sig, DOMAIN + _raw(trusted) + new_raw)
    except InvalidSignature as e:
        raise ValueError("Rotation not signed by the currently trusted sender key") from e
    return Ed25519PublicKey.from_public_bytes(new_raw)
