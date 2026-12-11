import sys
from pathlib import Path

from crypto import decrypt_data, encrypt_data, generate_root_key
from cryptography.exceptions import InvalidTag
from merkle import merkle_root
from ratchet import ratchet


def commitment(segments: list[tuple[bytes, bytes]]) -> bytes:
    """Merkle root over nonce||ciphertext of every segment, in order."""
    return merkle_root([nc + ct for nc, ct in segments])


def main(path: str | None = None) -> None:
    default = Path(__file__).resolve().parent.parent / "data" / "sample.txt"
    data = Path(path or default).read_bytes()

    print("Generating root key...")
    root0 = generate_root_key()

    print("Encrypting segments...")
    segments = encrypt_data(root0, data)

    print("Building Merkle tree...")
    mroot = commitment(segments)
    print(f"Merkle root: {mroot.hex()}")

    # Sender side: advance the ratchet. root0 is only kept by the recipient.
    root1 = ratchet(root0)
    root2 = ratchet(root1)
    print(f"Ratchet: root0 != root1 != root2 -> {len({root0, root1, root2}) == 3}")

    # Recipient side: check integrity against the Merkle root (no key needed)...
    if commitment(segments) != mroot:
        raise RuntimeError("Merkle verification failed")
    # ...then decrypt with the epoch-0 key.
    if decrypt_data(root0, segments) != data:
        raise RuntimeError("Round-trip verification failed")

    # Data is bound to its epoch: the ratcheted key must not open it.
    try:
        decrypt_data(root1, segments)
    except InvalidTag:
        print("Ratcheted key rejected (InvalidTag).")
    else:
        raise RuntimeError("Ratcheted key unexpectedly decrypted epoch-0 data")

    print("Encryption completed.")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
