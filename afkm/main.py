"""AFKM-256 CLI.

    main.py [FILE]                 demo: two files, two epochs, in memory
    main.py encrypt FILE [KEYDIR]  write FILE.afkm, advance the ratchet
    main.py decrypt FILE.afkm [KEYDIR]
"""
import json
import sys
from pathlib import Path

from container import pack, unpack
from crypto import decrypt_data, encrypt_data, generate_root_key
from cryptography.exceptions import InvalidTag
from ratchet import RatchetState, key_at

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KEYDIR = ROOT / "keys"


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


def _load(keydir: Path, create: bool) -> tuple[bytes, RatchetState]:
    root_f, state_f = keydir / "root.key", keydir / "state.json"
    if not root_f.exists():
        if not create:
            raise FileNotFoundError(f"No root key in {keydir}")
        keydir.mkdir(parents=True, exist_ok=True)
        root = generate_root_key()
        root_f.write_text(root.hex())
        state_f.write_text(json.dumps({"epoch": 0, "key": root.hex()}))
    root = bytes.fromhex(root_f.read_text())
    s = json.loads(state_f.read_text())
    return root, RatchetState(s["epoch"], bytes.fromhex(s["key"]))


def cli_encrypt(src: Path, keydir: Path) -> Path:
    _, state = _load(keydir, create=True)
    epoch = state.epoch
    out = src.with_name(src.name + ".afkm")
    out.write_bytes(encrypt_file(src.read_bytes(), state))
    (keydir / "state.json").write_text(json.dumps({"epoch": state.epoch, "key": state.key.hex()}))
    print(f"{out} (epoch {epoch}; ratchet now at {state.epoch})")
    return out


def cli_decrypt(src: Path, keydir: Path) -> Path:
    root, _ = _load(keydir, create=False)
    out = src.with_suffix(".dec") if src.suffix == ".afkm" else src.with_name(src.name + ".dec")
    out.write_bytes(decrypt_blob(src.read_bytes(), root))
    print(out)
    return out


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ("encrypt", "decrypt") and len(args) >= 2:
        keydir = Path(args[2]) if len(args) > 2 else DEFAULT_KEYDIR
        (cli_encrypt if args[0] == "encrypt" else cli_decrypt)(Path(args[1]), keydir)
    else:
        demo(args[0] if args else None)


if __name__ == "__main__":
    main()
