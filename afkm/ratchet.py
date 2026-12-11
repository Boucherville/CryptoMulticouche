"""One-way key ratchet: a previous key cannot be recovered from the next one."""
from dataclasses import dataclass

from crypto import derive_key, generate_root_key


def ratchet(root: bytes) -> bytes:
    return derive_key(root, b"AFKM-ratchet")


def key_at(root: bytes, epoch: int) -> bytes:
    """Recipient side: derive the epoch key from root0 by ratcheting `epoch` times."""
    key = root
    for _ in range(epoch):
        key = ratchet(key)
    return key


@dataclass
class RatchetState:
    """Sender side: holds only the current epoch key (forward secrecy)."""

    epoch: int
    key: bytes

    @classmethod
    def new(cls, root: bytes | None = None) -> "RatchetState":
        return cls(0, root if root is not None else generate_root_key())

    def advance(self) -> None:
        self.key = ratchet(self.key)
        self.epoch += 1
