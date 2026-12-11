import os

import pytest
from crypto import (
    decrypt_data,
    decrypt_segment,
    encrypt_data,
    encrypt_segment,
    generate_root_key,
)
from cryptography.exceptions import InvalidTag
from merkle import merkle_root
from ratchet import ratchet


def test_roundtrip() -> None:
    r = generate_root_key()
    data = os.urandom(5000)
    assert decrypt_data(r, encrypt_data(r, data, 1024)) == data


def test_empty() -> None:
    r = generate_root_key()
    assert decrypt_data(r, encrypt_data(r, b"")) == b""


def test_tampered_ciphertext() -> None:
    r = generate_root_key()
    nc, ct = encrypt_segment(r, 0, 1, b"hello")
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    with pytest.raises(InvalidTag):
        decrypt_segment(r, 0, 1, nc, bad)


def test_wrong_key() -> None:
    nc, ct = encrypt_segment(generate_root_key(), 0, 1, b"hello")
    with pytest.raises(InvalidTag):
        decrypt_segment(generate_root_key(), 0, 1, nc, ct)


def test_wrong_nonce() -> None:
    r = generate_root_key()
    _nc, ct = encrypt_segment(r, 0, 1, b"hello")
    with pytest.raises(InvalidTag):
        decrypt_segment(r, 0, 1, os.urandom(12), ct)


def test_segment_order() -> None:
    r = generate_root_key()
    segs = encrypt_data(r, os.urandom(3000), 1000)
    segs[0], segs[1] = segs[1], segs[0]
    with pytest.raises(InvalidTag):
        decrypt_data(r, segs)


def test_truncation() -> None:
    r = generate_root_key()
    segs = encrypt_data(r, os.urandom(3000), 1000)
    with pytest.raises(InvalidTag):
        decrypt_data(r, segs[:-1])


def test_ratchet() -> None:
    r0 = generate_root_key()
    r1 = ratchet(r0)
    r2 = ratchet(r1)
    assert r0 != r1 and r1 != r2 and r0 != r2
    assert ratchet(r0) == r1  # deterministic


def test_merkle() -> None:
    a = merkle_root([b"a", b"b", b"c"])
    assert a == merkle_root([b"a", b"b", b"c"])
    assert a != merkle_root([b"a", b"b", b"d"])
    assert a != merkle_root([b"b", b"a", b"c"])


def test_fuzz() -> None:
    r = generate_root_key()
    for _ in range(10_000):
        m = os.urandom(int.from_bytes(os.urandom(1), "big") % 200)
        nc, ct = encrypt_segment(r, 0, 1, m)
        assert decrypt_segment(r, 0, 1, nc, ct) == m


def test_merkle_empty() -> None:
    assert len(merkle_root([])) == 32


def test_main_end_to_end(capsys: pytest.CaptureFixture[str]) -> None:
    import main

    main.main()
    out = capsys.readouterr().out
    assert "Encryption completed." in out
    assert "Ratcheted key rejected" in out


def test_commitment_detects_tampering() -> None:
    from main import commitment

    r = generate_root_key()
    segs = encrypt_data(r, os.urandom(3000), 1000)
    c = commitment(segs)
    nc, ct = segs[1]
    segs[1] = (nc, bytes([ct[0] ^ 1]) + ct[1:])
    assert commitment(segs) != c
