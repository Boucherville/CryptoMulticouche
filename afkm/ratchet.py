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
    generation: int = 0  # number of revocations issued: only ever increases

    @classmethod
    def new(cls, root: bytes | None = None, generation: int = 0) -> "RatchetState":
        return cls(0, root if root is not None else generate_root_key(), generation)

    def advance(self) -> None:
        self.key = ratchet(self.key)
        self.epoch += 1


MAX_SKIP = 1000  # largest forward jump accepted from an (unauthenticated) epoch field
MAX_SKIPPED_KEYS = 1000  # skipped keys kept for out-of-order files; oldest are destroyed first


@dataclass
class RecipientState:
    """Recipient side: the key of the next expected epoch plus keys of skipped epochs.

    A key is destroyed as soon as its file has been decrypted, so a stolen state
    cannot open files that were already decrypted (forward secrecy), and a file
    can be decrypted only once (no replay).
    """

    next_epoch: int
    key: bytes
    skipped: dict[int, bytes]
    generation: int = 0  # last revocation applied; an older or equal certificate is refused

    @classmethod
    def new(cls, root: bytes, generation: int = 0) -> "RecipientState":
        return cls(0, root, {}, generation)

    def candidate(self, epoch: int) -> bytes:
        """Key for `epoch` WITHOUT changing the state (the epoch field is not yet authenticated)."""
        if epoch in self.skipped:
            return self.skipped[epoch]
        if epoch < self.next_epoch:
            raise ValueError(f"Epoch {epoch} already used, or its key was destroyed")
        if epoch - self.next_epoch > MAX_SKIP:
            raise ValueError(
                f"Epoch {epoch} is too far ahead of {self.next_epoch} (more than {MAX_SKIP} files missed): "
                "the sender must run 'revoke' and you 'accept-revocation' to restart the chain"
            )
        return key_at(self.key, epoch - self.next_epoch)

    def consume(self, epoch: int) -> None:
        """Call only after the file of `epoch` authenticated: destroys that key."""
        if epoch in self.skipped:
            del self.skipped[epoch]
            return
        self.candidate(epoch)  # same checks as above
        key = self.key
        for e in range(self.next_epoch, epoch):
            self.skipped[e] = key
            key = ratchet(key)
        self.key = ratchet(key)  # the key of `epoch` itself is dropped
        self.next_epoch = epoch + 1
        for old in sorted(self.skipped)[: max(0, len(self.skipped) - MAX_SKIPPED_KEYS)]:
            del self.skipped[old]

    def to_dict(self) -> dict[str, object]:
        return {
            "next": self.next_epoch,
            "key": self.key.hex(),
            "skipped": {str(e): k.hex() for e, k in self.skipped.items()},
            "generation": self.generation,
        }

    @classmethod
    def from_dict(cls, d: object) -> "RecipientState":
        try:
            if not isinstance(d, dict):
                raise TypeError("not a mapping")
            nxt, key, skipped = d["next"], bytes.fromhex(d["key"]), d["skipped"]
            gen = d.get("generation", 0)
            if not isinstance(gen, int) or isinstance(gen, bool) or gen < 0:
                raise ValueError("bad generation")
            if not isinstance(nxt, int) or isinstance(nxt, bool) or nxt < 0:
                raise ValueError("bad epoch")
            if len(key) != 32 or not isinstance(skipped, dict) or len(skipped) > MAX_SKIPPED_KEYS:
                raise ValueError("bad key")
            sk = {int(e): bytes.fromhex(k) for e, k in skipped.items()}
            if any(not 0 <= e < nxt or len(k) != 32 for e, k in sk.items()):
                raise ValueError("bad skipped key")
        except (KeyError, ValueError, TypeError) as e:
            raise ValueError("Invalid recipient state") from e
        return cls(nxt, key, sk, gen)
