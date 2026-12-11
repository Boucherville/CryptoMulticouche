"""AFKM-256 CLI.

    main.py [FILE]                 demo: two files, two epochs, in memory
    main.py init [SENDER_DIR] [RECIPIENT_DIR]   root.key -> recipient, state.json -> sender
    main.py encrypt FILE [SENDER_DIR]           write FILE.afkm, advance the ratchet
    main.py decrypt FILE.afkm [RECIPIENT_DIR]
"""
import json
import sys
from pathlib import Path

from container import pack, unpack
from crypto import decrypt_data, encrypt_data, generate_root_key
from cryptography.exceptions import InvalidTag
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


def _save_state(sender_dir: Path, state: RatchetState) -> None:
    (sender_dir / "state.json").write_text(json.dumps({"epoch": state.epoch, "key": state.key.hex()}))


def cli_init(sender_dir: Path, recipient_dir: Path) -> None:
    """Generate root0: the recipient keeps it, the sender keeps only the ratchet state."""
    if (sender_dir / "state.json").exists() or (recipient_dir / "root.key").exists():
        raise FileExistsError("Keys already initialised; refusing to overwrite")
    sender_dir.mkdir(parents=True, exist_ok=True)
    recipient_dir.mkdir(parents=True, exist_ok=True)
    root = generate_root_key()
    (recipient_dir / "root.key").write_text(root.hex())
    _save_state(sender_dir, RatchetState.new(root))
    print(f"Sender state: {sender_dir / 'state.json'}")
    print(f"Recipient key: {recipient_dir / 'root.key'}")


def cli_encrypt(src: Path, sender_dir: Path) -> Path:
    s = json.loads((sender_dir / "state.json").read_text())
    state = RatchetState(s["epoch"], bytes.fromhex(s["key"]))
    epoch = state.epoch
    out = src.with_name(src.name + ".afkm")
    out.write_bytes(encrypt_file(src.read_bytes(), state))
    _save_state(sender_dir, state)
    print(f"{out} (epoch {epoch}; ratchet now at {state.epoch})")
    return out


def cli_decrypt(src: Path, recipient_dir: Path) -> Path:
    root = bytes.fromhex((recipient_dir / "root.key").read_text())
    out = src.with_suffix(".dec") if src.suffix == ".afkm" else src.with_name(src.name + ".dec")
    out.write_bytes(decrypt_blob(src.read_bytes(), root))
    print(out)
    return out


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    cmd, rest = (args[0], args[1:]) if args else ("", [])
    if cmd == "init":
        cli_init(Path(rest[0]) if rest else SENDER_DIR, Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR)
    elif cmd == "encrypt" and rest:
        cli_encrypt(Path(rest[0]), Path(rest[1]) if len(rest) > 1 else SENDER_DIR)
    elif cmd == "decrypt" and rest:
        cli_decrypt(Path(rest[0]), Path(rest[1]) if len(rest) > 1 else RECIPIENT_DIR)
    else:
        demo(args[0] if args else None)


if __name__ == "__main__":
    main()
