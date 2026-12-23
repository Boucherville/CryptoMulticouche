"""AFKM-256 CLI.

    main.py [FILE]                 demo: two files, two epochs, in memory
    main.py init [SENDER_DIR] [RECIPIENT_DIR] [REVOCATION_DIR]   state.json (+ Ed25519 signing key) -> sender,
                                                recipient.json (+ sender public key) -> recipient
                                                (both password-protected; prompt, or
                                                AFKM_SENDER_PASSWORD / AFKM_RECIPIENT_PASSWORD)
    main.py encrypt FILE [SENDER_DIR]           write signed FILE.afkm, advance the ratchet
    main.py decrypt FILE.afkm [RECIPIENT_DIR]   verify signature, decrypt once, destroy the key
    main.py verify FILE.afkm [RECIPIENT_DIR]    check signature and Merkle root only (no state change)
    main.py rotate-key [SENDER_DIR] [OUT]       new signing key; OUT (default SENDER_DIR/rotation-DATE.afkmrot)
                                                is signed by the old key, to hand to the recipient
    main.py accept-rotation FILE [RECIPIENT_DIR]   trust the new key if the old one vouches for it
    main.py revoke [SENDER_DIR] [REVOCATION_DIR] [OUT]   compromise: new signing key AND new root, certificate
                                                signed by the OFFLINE revocation key (REVOCATION_DIR)
    main.py accept-revocation FILE [RECIPIENT_DIR]   apply it (asks the transfer password)
    main.py rotate-revocation REVOCATION_DIR [OUT]   new revocation key, vouched for by the old one
    main.py accept-revocation-rotation FILE [RECIPIENT_DIR]   trust the new revocation key
"""
import contextlib
import getpass
import hashlib
import json
import os
import struct
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import revocation
import rotation
from container import decrypt_stream, pack, unpack, verify_stream, write_stream
from crypto import decrypt_data, encrypt_data, generate_root_key
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from keystore import dir_lock, fsync_dir, publish_exclusive, seal, unseal, write_atomic
from ratchet import RatchetState, RecipientState, key_at

ROOT = Path(__file__).resolve().parent.parent
SENDER_DIR = ROOT / "keys" / "sender"
RECIPIENT_DIR = ROOT / "keys" / "recipient"


OLD_KEYS = "Key files from an older version: recreate them with 'init'"
CORRUPT = "Key file content is invalid (corrupted?): restore it from a backup"


def _stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime())


def _refuse_existing(path: Path) -> None:
    if os.path.lexists(path):
        raise FileExistsError(
            f"{path} already exists: hand it over, or delete it if it is a leftover of an interrupted command"
        )


def _json(blob: bytes) -> Any:
    try:
        return json.loads(blob)
    except ValueError as e:  # valid AES-GCM content that is not JSON
        raise ValueError(CORRUPT) from e


def _private_raw(sk: Ed25519PrivateKey) -> bytes:
    return sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def _public_raw(pk: Ed25519PublicKey) -> bytes:
    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw)


def _fingerprint_raw(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:32]


def _fingerprint(pk: Ed25519PublicKey) -> str:
    return _fingerprint_raw(_public_raw(pk))


def encrypt_file(data: bytes, state: RatchetState, signer: Ed25519PrivateKey) -> bytes:
    """Encrypt and sign under the current epoch key, then advance (old key is dropped)."""
    blob = pack(state.epoch, encrypt_data(state.key, data), signer)
    state.advance()
    return blob


def demo(path: str | None) -> None:
    data = Path(path or ROOT / "data" / "sample.txt").read_bytes()

    print("Generating root key...")
    root0 = generate_root_key()
    sender, recipient = RatchetState.new(root0), RecipientState.new(root0)
    signer = Ed25519PrivateKey.generate()
    pub = signer.public_key()

    print("Encrypting segments...")
    blob0 = encrypt_file(data, sender, signer)
    blob1 = encrypt_file(data, sender, signer)

    print("Building Merkle tree...")
    print(f"Epochs: {unpack(blob0, pub)[0]} -> {unpack(blob1, pub)[0]} (sender now at {sender.epoch})")

    # Origin: a file re-built by anyone without the signing key is refused.
    _, segs0 = unpack(blob0, pub)
    try:
        unpack(pack(0, segs0, Ed25519PrivateKey.generate()), pub)
    except ValueError:
        print("Forged signature rejected.")
    else:
        raise RuntimeError("Forged container accepted")

    # Out of order: epoch 1 first (epoch 0's key is kept as a skipped key), then epoch 0.
    for blob in (blob1, blob0):
        epoch, segments = unpack(blob, pub)
        if decrypt_data(recipient.candidate(epoch), segments) != data:
            raise RuntimeError("Round-trip verification failed")
        recipient.consume(epoch)
    print(f"Recipient decrypted both (next epoch {recipient.next_epoch}, keys kept: {len(recipient.skipped)}).")

    # Forward secrecy and replay: the keys of decrypted files are gone.
    try:
        recipient.candidate(0)
    except ValueError:
        print("Replay rejected: epoch 0 key destroyed.")
    else:
        raise RuntimeError("Destroyed key still available")

    # Epoch binding: another epoch's key must not open this data.
    try:
        decrypt_data(key_at(root0, 1), segs0)
    except InvalidTag:
        print("Wrong-epoch key rejected (InvalidTag).")
    else:
        raise RuntimeError("Wrong-epoch key unexpectedly decrypted data")

    print("Encryption completed.")


def get_password(role: str, confirm: bool = False) -> str:
    """AFKM_<ROLE>_PASSWORD from the environment (scripts/CI), else an interactive prompt."""
    pw = os.environ.get(f"AFKM_{role.upper()}_PASSWORD")
    if pw is None:
        pw = getpass.getpass(f"Password for the {role} keys: ")
        if confirm and getpass.getpass("Confirm password: ") != pw:
            raise ValueError("Passwords do not match")
    if not pw:
        raise ValueError("Empty password")
    return pw


def _save_sender(
    sender_dir: Path, state: RatchetState, signer: Ed25519PrivateKey, password: str, *, exclusive: bool = False
) -> None:
    payload = json.dumps(
        {
            "epoch": state.epoch,
            "key": state.key.hex(),
            "signing_key": _private_raw(signer).hex(),
            "generation": state.generation,
        }
    ).encode()
    write_atomic(sender_dir / "state.json", seal(payload, password), exclusive=exclusive)


def _load_sender(sender_dir: Path, password: str) -> tuple[RatchetState, Ed25519PrivateKey]:
    d = _json(unseal((sender_dir / "state.json").read_bytes(), password))
    try:
        if not isinstance(d, dict):
            raise TypeError("not a mapping")
        epoch, gen = d["epoch"], d.get("generation", 0)
        for n in (epoch, gen):  # the epoch is a u32 in the container, the generation in the certificate
            if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n < 2**32:
                raise ValueError("bad counter")
        key = bytes.fromhex(d["key"])
        if len(key) != 32:
            raise ValueError("bad key")
        state = RatchetState(epoch, key, gen)
        signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(d["signing_key"]))
    except KeyError as e:
        raise ValueError(OLD_KEYS) from e
    except (ValueError, TypeError) as e:
        raise ValueError(CORRUPT) from e
    return state, signer


def _save_recipient(
    recipient_dir: Path,
    state: RecipientState,
    sender_pub: Ed25519PublicKey,
    password: str,
    revocation_pub: Ed25519PublicKey | None = None,
    *,
    exclusive: bool = False,
) -> None:
    d: dict[str, object] = {**state.to_dict(), "sender_pub": _public_raw(sender_pub).hex()}
    if revocation_pub is not None:
        d["revocation_pub"] = _public_raw(revocation_pub).hex()
    write_atomic(recipient_dir / "recipient.json", seal(json.dumps(d).encode(), password), exclusive=exclusive)


def _load_recipient_full(
    recipient_dir: Path, password: str
) -> tuple[RecipientState, Ed25519PublicKey, Ed25519PublicKey | None]:
    d = _json(unseal((recipient_dir / "recipient.json").read_bytes(), password))
    if isinstance(d, dict) and not {"next", "key", "skipped"} <= d.keys():
        raise ValueError(OLD_KEYS)
    state = RecipientState.from_dict(d)
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(d["sender_pub"]))
        rev = d.get("revocation_pub")  # absent = older state; present but empty or malformed = corrupt
        rev_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(rev)) if rev is not None else None
    except KeyError as e:
        raise ValueError(OLD_KEYS) from e
    except (ValueError, TypeError) as e:
        raise ValueError(CORRUPT) from e
    return state, pub, rev_pub


def _load_recipient(recipient_dir: Path, password: str) -> tuple[RecipientState, Ed25519PublicKey]:
    state, pub, _ = _load_recipient_full(recipient_dir, password)
    return state, pub


def _check_not_initialised(sender_dir: Path, recipient_dir: Path, revocation_dir: Path) -> None:
    if (
        (sender_dir / "state.json").exists()
        or (recipient_dir / "recipient.json").exists()
        or (revocation_dir / "revocation.json").exists()
    ):
        raise FileExistsError("Keys already initialised; refusing to overwrite")


def cli_init(
    sender_dir: Path,
    recipient_dir: Path,
    sender_pw: str,
    recipient_pw: str,
    revocation_dir: Path,
    revocation_pw: str,
) -> None:
    """Generate root0 (the key of epoch 0), the sender's Ed25519 key pair and an
    independent revocation key pair.

    Each side keeps only its own state: the sender the ratchet and the signing key,
    the recipient the ratchet and the PUBLIC keys it trusts (signing, revocation).
    The revocation private key goes in its own directory: move it OFFLINE.
    """
    _check_not_initialised(sender_dir, recipient_dir, revocation_dir)
    for d in (sender_dir, recipient_dir, revocation_dir):
        existed = d.exists()
        d.mkdir(parents=True, exist_ok=True)
        if not existed:
            d.chmod(0o700)  # private to this user (no effect on Windows)
    with contextlib.ExitStack() as locks:
        for d in {p.resolve(): p for p in (sender_dir, recipient_dir, revocation_dir)}.values():
            locks.enter_context(dir_lock(d))
        _check_not_initialised(sender_dir, recipient_dir, revocation_dir)  # again, under the locks
        root = generate_root_key()
        signer, rev = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        created: list[Path] = []  # only what THIS run wrote is rolled back
        try:  # all or nothing: a half-initialised set would block every later 'init'
            # exclusive: a file that appeared since the check is never overwritten (nor, being
            # recorded only after its write succeeded, rolled back)
            _save_recipient(
                recipient_dir, RecipientState.new(root), signer.public_key(), recipient_pw, rev.public_key(), exclusive=True
            )
            created.append(recipient_dir / "recipient.json")
            _save_sender(sender_dir, RatchetState.new(root), signer, sender_pw, exclusive=True)
            created.append(sender_dir / "state.json")
            write_atomic(revocation_dir / "revocation.json", seal(_private_raw(rev), revocation_pw), exclusive=True)
            created.append(revocation_dir / "revocation.json")
        except BaseException:
            for f in created:
                f.unlink(missing_ok=True)
            raise
    print(f"Sender state: {sender_dir / 'state.json'}")
    print(f"Recipient state: {recipient_dir / 'recipient.json'}")
    print(f"Revocation key: {revocation_dir / 'revocation.json'}  <- move it OFFLINE")
    print(f"Sender public key fingerprint: {_fingerprint(signer.public_key())}")
    print(f"Revocation public key fingerprint: {_fingerprint(rev.public_key())}")


def _read_small(path: Path, size: int, *, at_most: bool = False) -> bytes:
    """Read a small file, refusing a wrong size BEFORE loading it (exactly `size`, or up to it)."""
    actual = path.stat().st_size
    if actual > size or (actual != size and not at_most):
        raise ValueError(f"{path} is not a valid file for this command (expected {'at most ' if at_most else ''}{size} bytes)")
    return path.read_bytes()


def _drop_cert_unless_stored(out: Path, still_old: Callable[[], bool]) -> None:
    """After a failed or interrupted state save: delete the certificate only if the old state is
    still what is on disk. If the new state was stored (the interrupt came after the replace) the
    certificate is the only way to migrate the recipient: keep it. Any doubt keeps it."""
    try:
        old = still_old()
    except Exception:  # noqa: BLE001 - unreadable state: do not destroy the certificate
        old = False
    if old:
        out.unlink(missing_ok=True)


def _tmp(path: Path) -> Path:
    return path.with_name(path.name + ".tmp")


def cli_encrypt(src: Path, sender_dir: Path, password: str) -> Path:
    out = src.with_name(src.name + ".afkm")
    with dir_lock(sender_dir):  # load -> advance -> save must not interleave
        _refuse_existing(out)  # before an epoch is consumed
        _refuse_existing(_tmp(out))  # may be the user's own file: never delete it
        state, signer = _load_sender(sender_dir, password)
        epoch, key = state.epoch, state.key
        if epoch + 1 >= 2**32:  # the counter is a u32 on disk and in the container
            raise ValueError("Epoch counter exhausted: run 'revoke' (new root) before encrypting more")
        size = src.stat().st_size
        state.advance()
        # Persist the advanced state first: a crash can skip an epoch (harmless)
        # but can never reuse one.
        _save_sender(sender_dir, state, signer, password)
        tmp = _tmp(out)
        maybe_published = False
        tmp_made = False  # only delete a temp file this run created
        try:
            with src.open("rb") as fin:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
                tmp_made = True
                with os.fdopen(fd, "wb") as fout:
                    write_stream(fin, fout, key, epoch, size, signer)
                    fout.flush()
                    os.fsync(fout.fileno())  # the data must be on disk before the name appears
            maybe_published = True  # from here an interrupt may have left the file behind
            try:
                publish_exclusive(tmp, out)
            except Exception:
                maybe_published = False  # an ordinary error: the name was not taken
                raise
            fsync_dir(out.parent)
        except BaseException:
            if not maybe_published:
                # Nothing was published, so the epoch was never used: give it back.
                # (A hard crash cannot run this; the recipient tolerates up to MAX_SKIP skipped epochs.)
                try:
                    _save_sender(sender_dir, RatchetState(epoch, key, state.generation), signer, password)
                except OSError as e2:  # keep the ORIGINAL error: it is the one the user needs
                    print(f"Warning: could not give epoch {epoch} back ({e2}); it is skipped.", file=sys.stderr)
            raise
        finally:
            if tmp_made:
                tmp.unlink(missing_ok=True)
    print(f"{out} (epoch {epoch}; ratchet now at {state.epoch})")
    return out


def cli_rotate_key(sender_dir: Path, out: Path, password: str) -> Path:
    """Replace the signing key. The rotation file is written BEFORE the state, so that a
    crash can never leave the sender with a new key and no certificate to migrate the
    recipient. A hard crash between the two leaves a rotation file for a key that was
    never stored: delete it (a rerun with the default timestamped name does NOT notice it: look for
    stray rotation-*.afkmrot files) and start again."""
    with dir_lock(sender_dir):
        _refuse_existing(out)
        state, old = _load_sender(sender_dir, password)
        new = Ed25519PrivateKey.generate()
        write_atomic(out, rotation.make(old, new.public_key()), exclusive=True)
        try:
            _save_sender(sender_dir, state, new, password)
        except BaseException:
            # never leave a certificate for a key that was not stored (nor drop one that was)
            _drop_cert_unless_stored(
                out, lambda: _public_raw(_load_sender(sender_dir, password)[1].public_key()) == _public_raw(old.public_key())
            )
            raise
    print(f"Rotation file: {out}")
    print(f"Old key fingerprint: {_fingerprint(old.public_key())}")
    print(f"New key fingerprint: {_fingerprint(new.public_key())}")
    print("Files signed with the old key are refused once the recipient accepts the rotation.")
    return out


def cli_accept_rotation(src: Path, recipient_dir: Path, password: str) -> None:
    with dir_lock(recipient_dir):
        state, pub, rev = _load_recipient_full(recipient_dir, password)
        new = rotation.verify(_read_small(src, rotation.SIZE), pub)
        if _public_raw(new) == _public_raw(pub):
            raise ValueError("This rotation file does not change the trusted key")
        _save_recipient(recipient_dir, state, new, password, rev)
    print(f"Trusted sender key: {_fingerprint(pub)} -> {_fingerprint(new)}")


def cli_revoke(sender_dir: Path, revocation_dir: Path, out: Path, sender_pw: str, revocation_pw: str, transfer_pw: str) -> Path:
    """Compromise recovery. Needs the OFFLINE revocation key. Writes the certificate
    BEFORE replacing the sender state, so a crash leaves the old state usable (a certificate
    left behind by a hard crash is NOT noticed by a rerun with the default timestamped name: look for
    stray revocation-*.afkmrev files and delete them, never hand one over)."""
    with contextlib.ExitStack() as locks:
        locks.enter_context(dir_lock(revocation_dir))
        if sender_dir.resolve() != revocation_dir.resolve():  # one lock per distinct directory
            locks.enter_context(dir_lock(sender_dir))
        _refuse_existing(out)
        rev = Ed25519PrivateKey.from_private_bytes(
            unseal((revocation_dir / "revocation.json").read_bytes(), revocation_pw)
        )
        state, old = _load_sender(sender_dir, sender_pw)
        new, root = Ed25519PrivateKey.generate(), generate_root_key()
        gen = state.generation + 1
        if gen >= 2**32:
            raise ValueError("Revocation counter exhausted: run 'init' again")
        write_atomic(out, revocation.make(rev, old.public_key(), new.public_key(), root, transfer_pw, gen), exclusive=True)
        try:
            _save_sender(sender_dir, RatchetState.new(root, gen), new, sender_pw)
        except BaseException:
            _drop_cert_unless_stored(
                out, lambda: _public_raw(_load_sender(sender_dir, sender_pw)[1].public_key()) == _public_raw(old.public_key())
            )
            raise
    print(f"Revocation certificate: {out}")
    print(f"Revoked key fingerprint: {_fingerprint(old.public_key())}")
    print(f"New sender key fingerprint: {_fingerprint(new.public_key())}")
    print("Epochs restart at 0. Send the certificate, and the transfer password by ANOTHER channel.")
    return out


def cli_accept_revocation(
    src: Path, recipient_dir: Path, password: str, transfer_pw: str, force: bool = False
) -> None:
    with dir_lock(recipient_dir):
        old_state, pub, rev = _load_recipient_full(recipient_dir, password)
        if rev is None:
            raise ValueError("No revocation key in these key files (created before 0.5.0): recreate them with 'init'")
        new, root, gen, revoked = revocation.open_cert(_read_small(src, revocation.MAX_SIZE, at_most=True), rev, old_state.generation, transfer_pw)
        if revoked != _public_raw(pub) and not force:
            raise ValueError(
                f"This certificate revokes a different key ({_fingerprint_raw(revoked)}) than the one you trust "
                f"({_fingerprint(pub)}). Normal if an attacker rotated you to his own key; otherwise a newer "
                "certificate may exist: check the fingerprints with the sender, then use --force."
            )
        # Old skipped keys belong to the revoked chain: dropped on purpose.
        _save_recipient(recipient_dir, RecipientState.new(root, gen), new, password, rev)
    print(f"Trusted sender key: {_fingerprint(pub)} -> {_fingerprint(new)} (ratchet restarted at epoch 0)")
    if revoked != _public_raw(pub):
        print(f"WARNING: --force applied; the certificate revoked {_fingerprint_raw(revoked)}, not the key you trusted.")
    print(
        f"Dropped {len(old_state.skipped)} key(s) of the old chain: files from it that were not "
        "decrypted yet can no longer be opened."
    )


def cli_rotate_revocation(revocation_dir: Path, out: Path, password: str) -> Path:
    """Planned rotation of the offline key. Certificate first, then the key file."""
    with dir_lock(revocation_dir):
        _refuse_existing(out)
        old = Ed25519PrivateKey.from_private_bytes(
            unseal((revocation_dir / "revocation.json").read_bytes(), password)
        )
        new = Ed25519PrivateKey.generate()
        write_atomic(out, rotation.make(old, new.public_key(), revocation=True), exclusive=True)
        try:
            write_atomic(revocation_dir / "revocation.json", seal(_private_raw(new), password))
        except BaseException:
            _drop_cert_unless_stored(
                out,
                lambda: unseal((revocation_dir / "revocation.json").read_bytes(), password) == _private_raw(old),
            )
            raise
    print(f"Rotation file: {out}")
    print(f"Old revocation key fingerprint: {_fingerprint(old.public_key())}")
    print(f"New revocation key fingerprint: {_fingerprint(new.public_key())}")
    return out


def cli_accept_revocation_rotation(src: Path, recipient_dir: Path, password: str) -> None:
    with dir_lock(recipient_dir):
        state, pub, rev = _load_recipient_full(recipient_dir, password)
        if rev is None:
            raise ValueError("No revocation key in these key files (created before 0.5.0): recreate them with 'init'")
        new = rotation.verify(_read_small(src, rotation.SIZE), rev, revocation=True)
        if _public_raw(new) == _public_raw(rev):
            raise ValueError("This rotation file does not change the trusted revocation key")
        _save_recipient(recipient_dir, state, pub, password, new)
    print(f"Trusted revocation key: {_fingerprint(rev)} -> {_fingerprint(new)}")


def cli_verify(src: Path, recipient_dir: Path, password: str) -> None:
    """Signature and Merkle root only: no key is used and no state changes."""
    _, pub = _load_recipient(recipient_dir, password)
    with src.open("rb") as fin:
        epoch, count = verify_stream(fin, pub)
    print(f"{src}: signature and Merkle root OK (epoch {epoch}, {count} segment(s))")


def cli_decrypt(src: Path, recipient_dir: Path, password: str) -> Path:
    """Decrypt once: the epoch key is destroyed afterwards (forward secrecy, no replay).

    Order matters: verify the signature and authenticate everything into a temp
    file, then persist the state with the key removed, then publish the plaintext.
    A crash after the state is saved leaves the plaintext in OUT.tmp rather than
    losing it.
    """
    with dir_lock(recipient_dir):
        return _decrypt_locked(src, recipient_dir, password)


def _epoch_key_still_stored(recipient_dir: Path, password: str, epoch: int) -> bool:
    """After an interrupted state save: is the epoch key still on disk? Any doubt answers False."""
    try:
        _load_recipient_full(recipient_dir, password)[0].candidate(epoch)
    except Exception:  # noqa: BLE001 - unreadable or key gone: treat the plaintext as the only copy
        return False
    return True


def _decrypt_locked(src: Path, recipient_dir: Path, password: str) -> Path:
    state, pub, rev = _load_recipient_full(recipient_dir, password)
    out = src.with_suffix(".dec") if src.suffix == ".afkm" else src.with_name(src.name + ".dec")
    if os.path.lexists(out):
        raise FileExistsError(f"{out} already exists: move or delete it first")
    tmp = _tmp(out)
    if os.path.lexists(tmp):  # (a dangling symlink counts) may be the only copy of a plaintext whose key is already destroyed
        raise FileExistsError(f"{tmp} exists: it may hold an earlier plaintext; recover it or delete it first")
    used: list[int] = []

    def key_for(epoch: int) -> bytes:
        used.append(epoch)
        return state.candidate(epoch)  # read-only; the epoch is signed, but stay defensive

    keep_tmp = False
    tmp_made = False  # only delete a temp file this run created
    try:
        with src.open("rb") as fin:  # open the source first: a failure here must not create the temp file
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            tmp_made = True
            with os.fdopen(fd, "wb") as fout:
                decrypt_stream(fin, fout, pub, key_for)
                fout.flush()
                os.fsync(fout.fileno())  # the plaintext must be on disk BEFORE the key is destroyed
        state.consume(used[0])
        keep_tmp = True  # from here an interrupt must never delete the only copy of the plaintext
        try:
            _save_recipient(recipient_dir, state, pub, password, rev)
        except Exception:
            keep_tmp = False  # the state write is atomic: the old state, key included, is intact
            raise
        except BaseException:  # interrupted: keep the plaintext only if the key is really gone
            keep_tmp = not _epoch_key_still_stored(recipient_dir, password, used[0])
            raise
        try:
            publish_exclusive(tmp, out)  # never overwrite something that appeared meanwhile
        except FileExistsError:
            raise FileExistsError(f"{out} appeared while decrypting; the plaintext is kept in {tmp}") from None
        except OSError as e:  # the key is already destroyed: say where the plaintext is
            raise OSError(f"{e} (the plaintext is kept in {tmp}: recover it from there)") from e
        fsync_dir(out.parent)
        keep_tmp = False
    except InvalidTag as e:
        raise ValueError("Authentication failed: wrong key or tampered file") from e
    finally:
        if tmp_made and not keep_tmp:
            tmp.unlink(missing_ok=True)
    print(out)
    return out


USAGE = """usage: main.py init [SENDER_DIR] [RECIPIENT_DIR] [REVOCATION_DIR]
       main.py revoke [SENDER_DIR] [REVOCATION_DIR] [OUT]
       main.py accept-revocation FILE [RECIPIENT_DIR] [--force]
       main.py rotate-revocation REVOCATION_DIR [OUT]
       main.py accept-revocation-rotation FILE [RECIPIENT_DIR]
       main.py rotate-key [SENDER_DIR] [OUT]
       main.py accept-rotation FILE [RECIPIENT_DIR]
       main.py encrypt FILE [SENDER_DIR]
       main.py decrypt FILE.afkm [RECIPIENT_DIR]
       main.py verify FILE.afkm [RECIPIENT_DIR]
       main.py [FILE]            (demo)"""


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    cmd, rest = (args[0], args[1:]) if args else ("", [])
    try:
        if cmd == "init":
            sender = Path(rest[0]) if rest else SENDER_DIR
            recipient = Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR
            revdir = Path(rest[2]) if len(rest) > 2 else sender.parent / "revocation"
            _check_not_initialised(sender, recipient, revdir)  # before asking for six passwords
            cli_init(
                sender,
                recipient,
                get_password("sender", True),
                get_password("recipient", True),
                revdir,
                get_password("revocation", True),
            )
        elif cmd == "revoke":
            sender = Path(rest[0]) if rest else SENDER_DIR
            revdir = Path(rest[1]) if len(rest) > 1 else sender.parent / "revocation"
            out = Path(rest[2]) if len(rest) > 2 else revdir / f"revocation-{_stamp()}.afkmrev"
            cli_revoke(
                sender, revdir, out, get_password("sender"), get_password("revocation"), get_password("transfer", True)
            )
        elif cmd == "rotate-revocation":
            if not rest:  # no default: it must be the directory of THIS deployment
                sys.exit(USAGE)
            revdir = Path(rest[0])
            out = Path(rest[1]) if len(rest) > 1 else revdir / f"revocation-rotation-{_stamp()}.afkmrot"
            cli_rotate_revocation(revdir, out, get_password("revocation"))
        elif cmd == "accept-revocation-rotation":
            if not rest:
                sys.exit(USAGE)
            recipient = Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR
            cli_accept_revocation_rotation(Path(rest[0]), recipient, get_password("recipient"))
        elif cmd == "accept-revocation":
            force = "--force" in rest
            rest = [a for a in rest if a != "--force"]
            if not rest:
                sys.exit(USAGE)
            recipient = Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR
            cli_accept_revocation(
                Path(rest[0]), recipient, get_password("recipient"), get_password("transfer"), force
            )
        elif cmd == "rotate-key":
            sender = Path(rest[0]) if rest else SENDER_DIR
            out = Path(rest[1]) if len(rest) > 1 else sender / f"rotation-{_stamp()}.afkmrot"
            cli_rotate_key(sender, out, get_password("sender"))
        elif cmd == "accept-rotation":
            if not rest:
                sys.exit(USAGE)
            recipient = Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR
            cli_accept_rotation(Path(rest[0]), recipient, get_password("recipient"))
        elif cmd in ("encrypt", "verify", "decrypt"):
            if not rest:
                sys.exit(USAGE)
            if cmd == "encrypt":
                sender = Path(rest[1]) if len(rest) > 1 else SENDER_DIR
                cli_encrypt(Path(rest[0]), sender, get_password("sender"))
            else:
                recipient = Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR
                fn = cli_verify if cmd == "verify" else cli_decrypt
                fn(Path(rest[0]), recipient, get_password("recipient"))
        elif not args or Path(args[0]).is_file():
            demo(args[0] if args else None)
        else:
            sys.exit(f"Unknown command or file: {args[0]}\n{USAGE}")
    except (ValueError, OSError, struct.error) as e:
        sys.exit(f"Error: {e}")
    except EOFError:
        sys.exit("Error: no password available (set AFKM_<ROLE>_PASSWORD or run interactively)")
    except KeyboardInterrupt:
        sys.exit("Interrupted")


if __name__ == "__main__":
    main()
