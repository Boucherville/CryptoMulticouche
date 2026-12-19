"""Password-protected key files: scrypt -> AES-256-GCM, with atomic writes."""
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = 1
SCRYPT_N = 2**17  # ~128 MiB, a few hundred ms
SCRYPT_R = 8
SCRYPT_P = 1
MAX_N = 2**20  # refuse absurd costs coming from an untrusted file
SALT_LEN = 16
NONCE_LEN = 12


def _kdf(password: str, salt: bytes, n: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=SCRYPT_R, p=SCRYPT_P).derive(
        password.encode("utf-8")
    )


def _aad(n: int) -> bytes:
    return f"AFKM-key-v{VERSION}|scrypt|{n}|{SCRYPT_R}|{SCRYPT_P}".encode()


def seal(plaintext: bytes, password: str) -> bytes:
    if not password:
        raise ValueError("Empty password")
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    key = _kdf(password, salt, SCRYPT_N)
    ct = AESGCM(key).encrypt(nonce, plaintext, _aad(SCRYPT_N))
    return json.dumps(
        {"v": VERSION, "kdf": "scrypt", "n": SCRYPT_N, "salt": salt.hex(), "nonce": nonce.hex(), "ct": ct.hex()}
    ).encode()


def unseal(blob: bytes, password: str) -> bytes:
    """Raises ValueError on a wrong password, corruption, or an unprotected/legacy file."""
    try:
        d = json.loads(blob)
        if d["v"] != VERSION or d["kdf"] != "scrypt":
            raise ValueError("Unsupported key file")
        n = int(d["n"])
        if not (2**10 <= n <= MAX_N) or n & (n - 1):
            raise ValueError("Invalid scrypt cost in key file")
        salt, nonce, ct = (bytes.fromhex(d[k]) for k in ("salt", "nonce", "ct"))
    except (KeyError, TypeError, json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ValueError(
            "Not a password-protected AFKM key file (unprotected files from older "
            "versions must be recreated with 'init')"
        ) from e
    try:
        return AESGCM(_kdf(password, salt, n)).decrypt(nonce, ct, _aad(n))
    except InvalidTag as e:
        raise ValueError("Wrong password or corrupted key file") from e


def write_atomic(path: Path, data: bytes) -> None:
    """Write to a temp file in the same directory, then replace: no half-written key file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
