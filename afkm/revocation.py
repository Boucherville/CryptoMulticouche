"""Revocation of a compromised sender: an offline key replaces the signing key AND the root.

An independent Ed25519 *revocation key* is created at `init`. Its public half is
stored by the recipient; its private half must be kept OFFLINE. A revocation
certificate, signed by it, tells the recipient to trust a new signing key and to
restart the ratchet from a new root key (the old chain is compromised too:
whoever holds the current epoch key can derive every later one).

    file : magic "AFKMV2\\0\\0" (8) | revoked public key (32) | new public key (32)
           | generation (u32) | sealed new root (u32 length + JSON blob) | signature (64)
    signed bytes : DOMAIN | everything before the signature

The certificate applies whatever signing key the recipient currently trusts (an
attacker holding the stolen key could have rotated the recipient to another one);
what stops a replay is the generation: it must be higher than the last one applied.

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

MAGIC = b"AFKMV2\x00\x00"
DOMAIN = b"AFKM-revocation-v2\x00"
SIG_LEN = 64
MAX_SEALED = 4096
MAX_SIZE = len(MAGIC) + 64 + 8 + MAX_SEALED + SIG_LEN  # the largest valid certificate


def _raw(pk: Ed25519PublicKey) -> bytes:
    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw)


def make(
    rev_key: Ed25519PrivateKey,
    revoked: Ed25519PublicKey,
    new_pub: Ed25519PublicKey,
    new_root: bytes,
    transfer_password: str,
    generation: int,
) -> bytes:
    sealed = seal(new_root, transfer_password)
    body = MAGIC + _raw(revoked) + _raw(new_pub) + struct.pack(">II", generation, len(sealed)) + sealed
    return body + rev_key.sign(DOMAIN + body)


def open_cert(
    blob: bytes, rev_pub: Ed25519PublicKey, last_generation: int, transfer_password: str
) -> tuple[Ed25519PublicKey, bytes, int, bytes]:
    """Return (new public key, new root, generation, raw revoked key) or raise ValueError."""
    head = len(MAGIC) + 64 + 8
    if len(blob) < head + SIG_LEN or not blob.startswith(MAGIC):
        raise ValueError("Not an AFKM revocation certificate")
    body, sig = blob[:-SIG_LEN], blob[-SIG_LEN:]
    try:
        rev_pub.verify(sig, DOMAIN + body)
    except InvalidSignature as e:
        raise ValueError("Certificate not signed by the revocation key") from e
    new_raw = body[40:72]
    gen, n = struct.unpack(">II", body[72:80])
    if n > MAX_SEALED or len(body) != head + n:
        raise ValueError("Malformed revocation certificate")
    if gen <= last_generation:
        raise ValueError("Certificate already applied, or older than the last one applied")
    root = unseal(body[head:], transfer_password)
    if len(root) != 32:
        raise ValueError("Malformed revocation certificate")
    return Ed25519PublicKey.from_public_bytes(new_raw), root, gen, body[8:40]
