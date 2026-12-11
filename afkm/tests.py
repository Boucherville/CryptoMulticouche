import os
from pathlib import Path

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

    main.main([])
    out = capsys.readouterr().out
    assert "Encryption completed." in out
    assert "Wrong-epoch key rejected" in out


def test_container_roundtrip_and_tamper() -> None:
    from container import pack, unpack

    r = generate_root_key()
    segs = encrypt_data(r, os.urandom(3000), 1000)
    blob = pack(7, segs)
    assert unpack(blob) == (7, segs)
    with pytest.raises(ValueError):
        unpack(blob[:-1])
    with pytest.raises(ValueError):
        unpack(blob + b"x")
    with pytest.raises(ValueError):
        unpack(b"junk" * 20)
    with pytest.raises(ValueError):
        unpack(b"short")
    bad = bytearray(blob)
    bad[-1] ^= 1
    with pytest.raises(ValueError, match="Merkle"):
        unpack(bytes(bad))


def test_ratchet_state_and_key_at() -> None:
    from ratchet import RatchetState, key_at

    r0 = generate_root_key()
    st = RatchetState.new(r0)
    for _ in range(3):
        st.advance()
    assert st.epoch == 3 and st.key == key_at(r0, 3)
    assert RatchetState.new().key != RatchetState.new().key


def test_cli_files_use_successive_epochs(tmp_path: Path) -> None:
    import main
    from container import unpack

    snd, rcp = tmp_path / "sender", tmp_path / "recipient"
    main.main(["init", str(snd), str(rcp)])
    assert [p.name for p in snd.iterdir()] == ["state.json"]
    assert [p.name for p in rcp.iterdir()] == ["root.key"]
    with pytest.raises(FileExistsError):
        main.main(["init", str(snd), str(rcp)])

    files = []
    for i in range(3):
        f = tmp_path / f"f{i}.txt"
        f.write_bytes(os.urandom(2000))
        files.append(f)
        main.main(["encrypt", str(f), str(snd)])
    for i, f in enumerate(files):
        enc = f.with_name(f.name + ".afkm")
        assert unpack(enc.read_bytes())[0] == i
        main.main(["decrypt", str(enc), str(rcp)])
        assert enc.with_suffix(".dec").read_bytes() == f.read_bytes()

    plain = tmp_path / "x.bin"
    plain.write_bytes(b"x")
    main.main(["encrypt", str(plain), str(snd)])
    assert main.cli_decrypt(plain.with_name("x.bin.afkm"), rcp).read_bytes() == b"x"
    with pytest.raises(FileNotFoundError):
        main.cli_decrypt(plain.with_name("x.bin.afkm"), tmp_path / "nokeys")
    # the sender directory alone cannot decrypt old files
    with pytest.raises(FileNotFoundError):
        main.cli_decrypt(files[0].with_name("f0.txt.afkm"), snd)
