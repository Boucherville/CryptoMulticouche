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


@pytest.fixture
def fast_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    import keystore

    monkeypatch.setattr(keystore, "SCRYPT_N", 2**10)
    monkeypatch.setenv("AFKM_SENDER_PASSWORD", "sender-pw")
    monkeypatch.setenv("AFKM_RECIPIENT_PASSWORD", "recipient-pw")


def test_keystore_roundtrip_and_failures(fast_scrypt: None) -> None:
    import json

    from keystore import seal, unseal

    blob = seal(b"secret", "pw")
    assert b"secret" not in blob and unseal(blob, "pw") == b"secret"
    assert seal(b"secret", "pw") != blob  # fresh salt and nonce
    with pytest.raises(ValueError, match="Wrong password"):
        unseal(blob, "other")
    with pytest.raises(ValueError, match="Empty password"):
        seal(b"x", "")
    d = json.loads(blob)
    d["ct"] = d["ct"][:-2] + ("00" if d["ct"][-2:] != "00" else "01")
    with pytest.raises(ValueError, match="Wrong password"):
        unseal(json.dumps(d).encode(), "pw")
    d = json.loads(blob)
    d["n"] = 2**11  # cost parameter is authenticated
    with pytest.raises(ValueError, match="Wrong password"):
        unseal(json.dumps(d).encode(), "pw")
    d["n"] = 2**30
    with pytest.raises(ValueError, match="Invalid scrypt cost"):
        unseal(json.dumps(d).encode(), "pw")
    d["n"] = 1000  # not a power of two
    with pytest.raises(ValueError, match="Invalid scrypt cost"):
        unseal(json.dumps(d).encode(), "pw")
    d["kdf"] = "md5"
    with pytest.raises(ValueError, match="Unsupported key file"):
        unseal(json.dumps(d).encode(), "pw")
    with pytest.raises(ValueError, match="Not a password-protected"):
        unseal(b'{"epoch": 0, "key": "00"}', "pw")  # legacy plaintext state
    with pytest.raises(ValueError, match="Not a password-protected"):
        unseal(b"not json", "pw")


def test_write_atomic(tmp_path: Path) -> None:
    from keystore import write_atomic

    f = tmp_path / "k"
    write_atomic(f, b"one")
    write_atomic(f, b"two")
    assert f.read_bytes() == b"two" and [p.name for p in tmp_path.iterdir()] == ["k"]


def test_cli_files_use_successive_epochs(tmp_path: Path, fast_scrypt: None) -> None:
    import main
    from container import unpack

    snd, rcp = tmp_path / "sender", tmp_path / "recipient"
    main.main(["init", str(snd), str(rcp)])
    assert [p.name for p in snd.iterdir()] == ["state.json"]
    assert [p.name for p in rcp.iterdir()] == ["root.key"]
    assert b"epoch" not in (snd / "state.json").read_bytes()  # sealed, not plaintext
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
    assert main.cli_decrypt(plain.with_name("x.bin.afkm"), rcp, "recipient-pw").read_bytes() == b"x"
    with pytest.raises(FileNotFoundError):
        main.cli_decrypt(plain.with_name("x.bin.afkm"), tmp_path / "nokeys", "recipient-pw")
    # the sender directory alone cannot decrypt old files
    with pytest.raises(FileNotFoundError):
        main.cli_decrypt(files[0].with_name("f0.txt.afkm"), snd, "sender-pw")


def test_cli_wrong_password_changes_nothing(tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch) -> None:
    import main

    snd, rcp = tmp_path / "sender", tmp_path / "recipient"
    main.main(["init", str(snd), str(rcp)])
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello")
    before = (snd / "state.json").read_bytes()

    monkeypatch.setenv("AFKM_SENDER_PASSWORD", "wrong")
    with pytest.raises(SystemExit, match="Wrong password"):
        main.main(["encrypt", str(f), str(snd)])
    assert (snd / "state.json").read_bytes() == before
    assert not f.with_name("a.txt.afkm").exists()

    monkeypatch.setenv("AFKM_SENDER_PASSWORD", "sender-pw")
    main.main(["encrypt", str(f), str(snd)])
    monkeypatch.setenv("AFKM_RECIPIENT_PASSWORD", "wrong")
    with pytest.raises(SystemExit, match="Wrong password"):
        main.main(["decrypt", str(f.with_name("a.txt.afkm")), str(rcp)])


def test_get_password(monkeypatch: pytest.MonkeyPatch) -> None:
    import main

    monkeypatch.delenv("AFKM_SENDER_PASSWORD", raising=False)
    answers = iter(["pw", "pw"])
    monkeypatch.setattr("getpass.getpass", lambda _p: next(answers))
    assert main.get_password("sender", confirm=True) == "pw"
    answers = iter(["a", "b"])
    with pytest.raises(ValueError, match="do not match"):
        main.get_password("sender", confirm=True)
    monkeypatch.setattr("getpass.getpass", lambda _p: "")
    with pytest.raises(ValueError, match="Empty password"):
        main.get_password("sender")
