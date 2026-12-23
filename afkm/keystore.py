"""Password-protected key files: scrypt -> AES-256-GCM, with atomic writes."""
import contextlib
import errno
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = 1
SCRYPT_N = 2**17  # ~128 MiB, a few hundred ms
SCRYPT_R = 8
SCRYPT_P = 1
MAX_N = 2**18  # ~256 MiB: refuse absurd costs coming from an untrusted file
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
        version, kdf, n = d["v"], d["kdf"], int(d["n"])
        salt, nonce, ct = (bytes.fromhex(d[k]) for k in ("salt", "nonce", "ct"))
    except (KeyError, TypeError, ValueError, OverflowError) as e:  # JSON and hex errors are ValueErrors
        raise ValueError(
            "Not a password-protected AFKM key file (unprotected files from older "
            "versions must be recreated with 'init')"
        ) from e
    if version != VERSION or kdf != "scrypt":
        raise ValueError("Unsupported key file")
    if not (2**10 <= n <= MAX_N) or n & (n - 1):
        raise ValueError("Invalid scrypt cost in key file")
    try:
        return AESGCM(_kdf(password, salt, n)).decrypt(nonce, ct, _aad(n))
    except InvalidTag as e:
        raise ValueError("Wrong password or corrupted key file") from e


def fsync_dir(directory: Path) -> None:
    """Make a rename durable (POSIX). Best effort: some filesystems refuse it, and by
    then the rename has already happened, so an error here must not look like a failure."""
    if sys.platform == "win32":
        return
    try:
        dfd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def publish_exclusive(tmp: Path, dst: Path) -> None:
    """Move tmp to dst, failing with FileExistsError instead of overwriting (no TOCTOU gap).

    Without hard links the name is first reserved with an empty file, then replaced: a
    hard kill between the two leaves a zero-length `dst` behind (delete it)."""
    if sys.platform == "win32":
        os.rename(tmp, dst)  # refuses to overwrite on Windows
    else:
        try:
            os.link(tmp, dst)  # atomic, fails if dst exists; the caller removes tmp
        except FileExistsError:
            raise
        except OSError:  # no hard links here (FAT/exFAT, some network or FUSE mounts)
            os.close(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))  # reserve the name
            try:
                os.replace(tmp, dst)
            except Exception:
                dst.unlink(missing_ok=True)  # do not leave the empty placeholder behind
                raise


def write_atomic(path: Path, data: bytes, *, exclusive: bool = False) -> None:
    """Write to a temp file in the same directory, then replace: no half-written key file.

    The file is created 0600, fsynced before the rename, and the temp file is
    removed if anything fails. With exclusive=True an existing `path` is never overwritten.
    """
    tmp = path.with_name(path.name + ".tmp")
    if exclusive and os.path.lexists(tmp):  # the name comes from the user: it may be their own file
        raise FileExistsError(f"{tmp} already exists: move or delete it first")
    if not exclusive:
        tmp.unlink(missing_ok=True)  # key files: the tool's own temp name, a leftover of a crash
    tmp_made = False  # only delete a temp file this call created
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        tmp_made = True
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if exclusive:
            publish_exclusive(tmp, path)
        else:
            os.replace(tmp, path)
        fsync_dir(path.parent)
    finally:
        if tmp_made:
            tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def dir_lock(directory: Path) -> Iterator[None]:
    """Exclusive, non-blocking lock on a directory (released by the OS if the process dies)."""
    if not directory.is_dir():
        raise ValueError(f"{directory}: key directory not found (run 'init' first, or check the path)")
    fd = os.open(directory / ".lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "r+b") as f:
        try:
            if sys.platform == "win32":
                import msvcrt

                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):  # contention
                raise ValueError(f"{directory} is in use by another afkm process") from e
            raise ValueError(f"{directory}: cannot lock this directory ({e}); is it on a filesystem without locking?") from e
        try:
            yield
        finally:
            if sys.platform == "win32":
                import msvcrt

                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
