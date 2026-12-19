"""AFKM-256 CLI.

    main.py [FILE]                 demo: two files, two epochs, in memory
    main.py init [SENDER_DIR] [RECIPIENT_DIR]   root.key -> recipient, state.json -> sender
                                                (both password-protected; prompt, or
                                                AFKM_SENDER_PASSWORD / AFKM_RECIPIENT_PASSWORD)
    main.py encrypt FILE [SENDER_DIR]           write FILE.afkm, advance the ratchet
    main.py decrypt FILE.afkm [RECIPIENT_DIR]
"""
import getpass
import json
import os
import sys
from pathlib import Path

from container import decrypt_stream, pack, unpack, write_stream
from crypto import decrypt_data, encrypt_data, generate_root_key
from cryptography.exceptions import InvalidTag
from keystore import seal, unseal, write_atomic
from ratchet import RatchetState, key_at

ROOT = Path(__file__).resolve().parent.parent
SENDER_DIR = ROOT / "keys" / "sender"
RECIPIENT_DIR = ROOT / "keys" / "recipient"


def encrypt_file(data: bytes, state: RatchetState) -> bytes:
    """Encrypt under the current epoch key, then advance (old key is dropped)."""
    blob = pack(state.epoch, encrypt_data(state.key, data))
    state.advance()
    return blob


def decrypt_blob(blob: bytes, root0: bytes) -> bytes:
    epoch, segments = unpack(blob)
    return decrypt_data(key_at(root0, epoch), segments)


def demo(path: str | None) -> None:
    data = Path(path or ROOT / "data" / "sample.txt").read_bytes()

    print("Generating root key...")
    root0 = generate_root_key()
    state = RatchetState.new(root0)

    print("Encrypting segments...")
    blob0 = encrypt_file(data, state)
    blob1 = encrypt_file(data, state)

    print("Building Merkle tree...")
    print(f"Epochs: {unpack(blob0)[0]} -> {unpack(blob1)[0]} (sender now at {state.epoch})")

    if decrypt_blob(blob0, root0) != data or decrypt_blob(blob1, root0) != data:
        raise RuntimeError("Round-trip verification failed")

    # Epoch binding: the epoch-1 key must not open epoch-0 data.
    _, segs0 = unpack(blob0)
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


def _save_state(sender_dir: Path, state: RatchetState, password: str) -> None:
    payload = json.dumps({"epoch": state.epoch, "key": state.key.hex()}).encode()
    write_atomic(sender_dir / "state.json", seal(payload, password))


def cli_init(sender_dir: Path, recipient_dir: Path, sender_pw: str, recipient_pw: str) -> None:
    """Generate root0: the recipient keeps it, the sender keeps only the ratchet state."""
    if (sender_dir / "state.json").exists() or (recipient_dir / "root.key").exists():
        raise FileExistsError("Keys already initialised; refusing to overwrite")
    sender_dir.mkdir(parents=True, exist_ok=True)
    recipient_dir.mkdir(parents=True, exist_ok=True)
    root = generate_root_key()
    write_atomic(recipient_dir / "root.key", seal(root, recipient_pw))
    _save_state(sender_dir, RatchetState.new(root), sender_pw)
    print(f"Sender state: {sender_dir / 'state.json'}")
    print(f"Recipient key: {recipient_dir / 'root.key'}")


def _tmp(path: Path) -> Path:
    return path.with_name(path.name + ".tmp")


def cli_encrypt(src: Path, sender_dir: Path, password: str) -> Path:
    s = json.loads(unseal((sender_dir / "state.json").read_bytes(), password))
    state = RatchetState(s["epoch"], bytes.fromhex(s["key"]))
    epoch, key = state.epoch, state.key
    out = src.with_name(src.name + ".afkm")
    size = src.stat().st_size
    state.advance()
    # Persist the advanced state first: a crash can skip an epoch (harmless)
    # but can never reuse one.
    with src.open("rb") as fin:
        _save_state(sender_dir, state, password)
        tmp = _tmp(out)
        try:
            with tmp.open("wb") as fout:
                write_stream(fin, fout, key, epoch, size)
            os.replace(tmp, out)
        finally:
            tmp.unlink(missing_ok=True)
    print(f"{out} (epoch {epoch}; ratchet now at {state.epoch})")
    return out


def cli_decrypt(src: Path, recipient_dir: Path, password: str) -> Path:
    root = unseal((recipient_dir / "root.key").read_bytes(), password)
    out = src.with_suffix(".dec") if src.suffix == ".afkm" else src.with_name(src.name + ".dec")
    tmp = _tmp(out)
    try:
        with src.open("rb") as fin, tmp.open("wb") as fout:
            decrypt_stream(fin, fout, lambda epoch: key_at(root, epoch))
        os.replace(tmp, out)
    except InvalidTag as e:
        raise ValueError("Authentication failed: wrong key or tampered file") from e
    finally:
        tmp.unlink(missing_ok=True)
    print(out)
    return out


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    cmd, rest = (args[0], args[1:]) if args else ("", [])
    try:
        if cmd == "init":
            sender = Path(rest[0]) if rest else SENDER_DIR
            recipient = Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR
            cli_init(sender, recipient, get_password("sender", True), get_password("recipient", True))
        elif cmd == "encrypt" and rest:
            sender = Path(rest[1]) if len(rest) > 1 else SENDER_DIR
            cli_encrypt(Path(rest[0]), sender, get_password("sender"))
        elif cmd == "decrypt" and rest:
            recipient = Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR
            cli_decrypt(Path(rest[0]), recipient, get_password("recipient"))
        else:
            demo(args[0] if args else None)
    except ValueError as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
