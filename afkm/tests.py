import os
import sys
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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from merkle import merkle_root
from ratchet import ratchet

SIGNER = Ed25519PrivateKey.generate()
PUB = SIGNER.public_key()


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
    assert "Replay rejected" in out
    assert "Forged signature rejected" in out


def test_container_roundtrip_and_tamper() -> None:
    from container import pack, unpack

    r = generate_root_key()
    segs = encrypt_data(r, os.urandom(3000), 1000)
    blob = pack(7, segs, SIGNER)
    assert unpack(blob, PUB) == (7, segs)
    for bad in (blob[:-1], blob + b"x", b"junk" * 40, b"short"):
        with pytest.raises(ValueError):
            unpack(bad, PUB)
    sig_flip = bytearray(blob)
    sig_flip[-1] ^= 1
    with pytest.raises(ValueError, match="Signature"):
        unpack(bytes(sig_flip), PUB)
    seg_flip = bytearray(blob)
    seg_flip[70] ^= 1  # inside the first segment: the signature still matches, the Merkle root does not
    with pytest.raises(ValueError, match="Merkle"):
        unpack(bytes(seg_flip), PUB)
    with pytest.raises(ValueError, match="Signature"):  # signed by someone else
        unpack(blob, Ed25519PrivateKey.generate().public_key())
    with pytest.raises(ValueError, match="Unsigned AFKM1"):  # downgrade to the old unsigned format
        unpack(b"AFKM1\x00" + blob[6:], PUB)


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
    monkeypatch.setenv("AFKM_REVOCATION_PASSWORD", "revocation-pw")
    monkeypatch.setenv("AFKM_TRANSFER_PASSWORD", "transfer-pw")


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
    snd, rcp = tmp_path / "sender", tmp_path / "recipient"
    main.main(["init", str(snd), str(rcp)])
    assert sorted(p.name for p in snd.iterdir() if p.name != ".lock") == ["state.json"]
    assert sorted(p.name for p in rcp.iterdir() if p.name != ".lock") == ["recipient.json"]
    assert b"epoch" not in (snd / "state.json").read_bytes()  # sealed, not plaintext
    with pytest.raises(SystemExit):
        main.main(["init", str(snd), str(rcp)])

    files = []
    for i in range(3):
        f = tmp_path / f"f{i}.txt"
        f.write_bytes(os.urandom(2000))
        files.append(f)
        main.main(["encrypt", str(f), str(snd)])
    for i, f in enumerate(files):
        enc = f.with_name(f.name + ".afkm")
        assert int.from_bytes(enc.read_bytes()[6:10], "big") == i
        main.main(["decrypt", str(enc), str(rcp)])
        assert enc.with_suffix(".dec").read_bytes() == f.read_bytes()

    plain = tmp_path / "x.bin"
    plain.write_bytes(b"x")
    main.main(["encrypt", str(plain), str(snd)])
    assert main.cli_decrypt(plain.with_name("x.bin.afkm"), rcp, "recipient-pw").read_bytes() == b"x"
    with pytest.raises(ValueError, match="key directory not found"):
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


def _stream_encrypt(key: bytes, data: bytes, epoch: int = 0, seg: int = 1000) -> bytes:
    import io

    from container import write_stream

    out = io.BytesIO()
    write_stream(io.BytesIO(data), out, key, epoch, len(data), SIGNER, seg)
    return out.getvalue()


def _stream_decrypt(blob: bytes, key: bytes) -> bytes:
    import io

    from container import decrypt_stream

    out = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), out, PUB, lambda _e: key)
    return out.getvalue()


@pytest.mark.parametrize("size", [0, 1, 999, 1000, 1001, 5000])
def test_stream_roundtrip_and_matches_in_memory_format(size: int) -> None:
    from container import unpack

    k, data = generate_root_key(), os.urandom(size)
    blob = _stream_encrypt(k, data, epoch=3)
    assert _stream_decrypt(blob, k) == data
    epoch, segs = unpack(blob, PUB)  # same on-disk format as pack()/unpack()
    assert epoch == 3 and decrypt_data(k, segs) == data


def test_stream_rejects_corruption() -> None:
    import io

    from container import pack, unpack, verify_stream

    k = generate_root_key()
    blob = _stream_encrypt(k, os.urandom(3000))
    for bad in (blob[:-1], blob + b"x", b"junk" * 40, b"short"):
        with pytest.raises(ValueError):
            verify_stream(io.BytesIO(bad), PUB)
    flipped = bytearray(blob)
    flipped[-70] ^= 1  # last ciphertext byte: signature fine, Merkle root not
    with pytest.raises(ValueError, match="Merkle"):
        verify_stream(io.BytesIO(bytes(flipped)), PUB)
    epoch_forged = bytearray(blob)
    epoch_forged[9] ^= 1  # the epoch is signed
    with pytest.raises(ValueError, match="Signature"):
        verify_stream(io.BytesIO(bytes(epoch_forged)), PUB)
    # A valid signature and Merkle root do not bypass GCM authentication.
    epoch, segs = unpack(blob, PUB)
    nc, ct = segs[0]
    segs[0] = (nc, bytes([ct[0] ^ 1]) + ct[1:])
    with pytest.raises(InvalidTag):
        _stream_decrypt(pack(epoch, segs, SIGNER), k)
    # Oversized length field is refused before any allocation (even if re-signed).
    huge = bytearray(blob)
    huge[46 + 12:46 + 16] = (2**31).to_bytes(4, "big")
    with pytest.raises(ValueError, match="too large"):
        verify_stream(io.BytesIO(bytes(huge)), PUB)


def test_stream_detects_source_changing() -> None:
    import io

    from container import write_stream

    k = generate_root_key()
    with pytest.raises(ValueError, match="changed"):
        write_stream(io.BytesIO(b"a" * 10), io.BytesIO(), k, 0, 20, SIGNER, 8)  # shorter than announced
    with pytest.raises(ValueError, match="changed"):
        write_stream(io.BytesIO(b"a" * 30), io.BytesIO(), k, 0, 20, SIGNER, 8)  # longer than announced


def test_stream_memory_is_bounded(tmp_path: Path) -> None:
    import io
    import tracemalloc

    from container import decrypt_stream, write_stream

    class Zeros(io.RawIOBase):
        def __init__(self, n: int) -> None:
            self.left = n

        def read(self, size: int = -1) -> bytes:
            n = min(size, self.left)
            self.left -= n
            return bytes(n)

    k, size = generate_root_key(), 16 * 1024 * 1024
    tracemalloc.start()
    with (tmp_path / "enc").open("w+b") as enc, (tmp_path / "dec").open("w+b") as dec:
        write_stream(Zeros(size), enc, k, 0, size, SIGNER, 64 * 1024)  # type: ignore[arg-type]
        decrypt_stream(enc, dec, PUB, lambda _e: k)
        assert dec.tell() == size
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 2 * 1024 * 1024  # 16 MiB processed with < 2 MiB of Python heap


def test_cli_failed_decrypt_leaves_no_output(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, rcp = tmp_path / "sender", tmp_path / "recipient"
    main.main(["init", str(snd), str(rcp)])
    f = tmp_path / "a.txt"
    f.write_bytes(os.urandom(5000))
    main.main(["encrypt", str(f), str(snd)])
    enc = tmp_path / "a.txt.afkm"
    assert not (tmp_path / "a.txt.afkm.tmp").exists()
    from container import pack, unpack

    _, signer = main._load_sender(snd, "sender-pw")
    _, pub = main._load_recipient(rcp, "recipient-pw")
    epoch, segs = unpack(enc.read_bytes(), pub)
    nc, ct = segs[0]
    segs[0] = (nc, bytes([ct[0] ^ 1]) + ct[1:])  # valid signature and Merkle root, invalid GCM tag
    enc.write_bytes(pack(epoch, segs, signer))
    with pytest.raises(SystemExit, match="Authentication failed"):
        main.main(["decrypt", str(enc), str(rcp)])
    assert sorted(p.name for p in tmp_path.iterdir() if p.is_file()) == ["a.txt", "a.txt.afkm"]


def test_cli_encrypt_missing_source_keeps_epoch(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, rcp = tmp_path / "sender", tmp_path / "recipient"
    main.main(["init", str(snd), str(rcp)])
    before = (snd / "state.json").read_bytes()
    with pytest.raises(SystemExit):
        main.main(["encrypt", str(tmp_path / "nope.txt"), str(snd)])
    assert (snd / "state.json").read_bytes() == before


def test_recipient_state_in_order_and_destroys_keys() -> None:
    from ratchet import RatchetState, RecipientState

    root = generate_root_key()
    snd, rcp = RatchetState.new(root), RecipientState.new(root)
    keys = []
    for _ in range(3):
        keys.append(snd.key)
        snd.advance()
    for e in range(3):
        assert rcp.candidate(e) == keys[e]
        assert rcp.candidate(e) == keys[e]  # candidate() never mutates
        rcp.consume(e)
    assert rcp.next_epoch == 3 and rcp.skipped == {} and rcp.key == snd.key
    for e in range(3):
        with pytest.raises(ValueError, match="already used"):
            rcp.candidate(e)
    blob = str(rcp.to_dict())
    assert not any(k.hex() in blob for k in keys)  # old keys are nowhere in the state


def test_recipient_state_out_of_order_and_limits() -> None:
    from ratchet import MAX_SKIP, RatchetState, RecipientState

    root = generate_root_key()
    snd, rcp = RatchetState.new(root), RecipientState.new(root)
    keys = []
    for _ in range(5):
        keys.append(snd.key)
        snd.advance()
    assert rcp.candidate(3) == keys[3]
    rcp.consume(3)  # jump ahead: keys 0..2 are kept as skipped
    assert sorted(rcp.skipped) == [0, 1, 2] and rcp.next_epoch == 4
    assert rcp.candidate(1) == keys[1]
    rcp.consume(1)
    assert sorted(rcp.skipped) == [0, 2]
    with pytest.raises(ValueError, match="already used"):
        rcp.candidate(1)
    with pytest.raises(ValueError, match="too far ahead"):
        rcp.candidate(rcp.next_epoch + MAX_SKIP + 1)
    assert rcp.candidate(rcp.next_epoch + MAX_SKIP)  # the boundary is accepted


def test_recipient_state_prunes_oldest_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    import ratchet

    monkeypatch.setattr(ratchet, "MAX_SKIPPED_KEYS", 3)
    rcp = ratchet.RecipientState.new(generate_root_key())
    rcp.consume(6)  # skips 0..5, only the newest 3 survive
    assert sorted(rcp.skipped) == [3, 4, 5]
    with pytest.raises(ValueError, match="already used"):
        rcp.candidate(0)


def test_recipient_state_serialization() -> None:
    from ratchet import RecipientState

    rcp = RecipientState.new(generate_root_key())
    rcp.consume(2)
    assert RecipientState.from_dict(rcp.to_dict()) == rcp
    good = rcp.to_dict()
    bad_cases: list[object] = [
        None,
        {},
        {**good, "next": -1},
        {**good, "next": True},
        {**good, "key": "00"},
        {**good, "key": "zz"},
        {**good, "skipped": []},
        {**good, "skipped": {"9": "00" * 32}},  # epoch not below `next`
        {**good, "skipped": {"0": "00"}},
    ]
    for bad in bad_cases:
        with pytest.raises(ValueError, match="Invalid recipient state"):
            RecipientState.from_dict(bad)


def _cli_setup(tmp_path: Path, n: int) -> tuple[Path, Path, list[Path], list[bytes]]:
    import main

    snd, rcp = tmp_path / "sender", tmp_path / "recipient"
    main.main(["init", str(snd), str(rcp)])
    encs, plains = [], []
    for i in range(n):
        f = tmp_path / f"f{i}.txt"
        f.write_bytes(os.urandom(2500))
        plains.append(f.read_bytes())
        main.main(["encrypt", str(f), str(snd)])
        encs.append(tmp_path / f"f{i}.txt.afkm")
    return snd, rcp, encs, plains


def test_cli_decrypts_only_once_and_out_of_order(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 3)
    for i in (2, 0, 1):  # out of order
        main.main(["decrypt", str(encs[i]), str(rcp)])
        assert encs[i].with_suffix(".dec").read_bytes() == plains[i]
    before = (rcp / "recipient.json").read_bytes()
    encs[1].with_suffix(".dec").unlink()
    with pytest.raises(SystemExit, match="already used"):  # replay
        main.main(["decrypt", str(encs[1]), str(rcp)])
    assert (rcp / "recipient.json").read_bytes() == before
    assert not encs[1].with_suffix(".dec").exists()


def test_cli_stolen_recipient_state_cannot_open_decrypted_files(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _, rcp, encs, _ = _cli_setup(tmp_path, 2)
    main.main(["decrypt", str(encs[0]), str(rcp)])
    encs[0].with_suffix(".dec").unlink()  # decrypt refuses to overwrite an existing output
    stolen = (rcp / "recipient.json").read_bytes()  # attacker copies the state now
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    (attacker / "recipient.json").write_bytes(stolen)
    with pytest.raises(SystemExit, match="already used"):
        main.main(["decrypt", str(encs[0]), str(attacker)])  # epoch 0 is gone
    main.main(["decrypt", str(encs[1]), str(attacker)])  # not yet decrypted: still exposed


def test_cli_forged_epoch_does_not_burn_keys(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 2)
    state_before = (rcp / "recipient.json").read_bytes()
    good = encs[0].read_bytes()
    for fake_epoch in (5, 10**9):
        forged = bytearray(good)
        forged[6:10] = fake_epoch.to_bytes(4, "big")  # the epoch is covered by the signature
        encs[0].write_bytes(bytes(forged))
        with pytest.raises(SystemExit, match="Signature verification failed"):
            main.main(["decrypt", str(encs[0]), str(rcp)])
        assert (rcp / "recipient.json").read_bytes() == state_before
    encs[0].write_bytes(good)  # the genuine file still works afterwards
    main.main(["decrypt", str(encs[0]), str(rcp)])
    assert encs[0].with_suffix(".dec").read_bytes() == plains[0]


def _fail_replace_for(monkeypatch: pytest.MonkeyPatch, suffix: str) -> None:
    real = os.replace

    def flaky(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        if str(dst).endswith(suffix):
            raise OSError("disk error")
        real(src, dst)

    monkeypatch.setattr(os, "replace", flaky)


def test_cli_keeps_plaintext_if_publishing_fails(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 1)
    with monkeypatch.context() as m:
        def refuse(tmp: Path, dst: Path) -> None:
            raise OSError("disk error")

        m.setattr(main, "publish_exclusive", refuse)  # the state is saved, then publishing fails
        with pytest.raises(SystemExit, match="disk error"):
            main.main(["decrypt", str(encs[0]), str(rcp)])
    # The key was destroyed, so the plaintext must survive in the temp file.
    assert (tmp_path / "f0.txt.dec.tmp").read_bytes() == plains[0]
    with pytest.raises(SystemExit, match="exists"):  # a retry must not destroy it
        main.main(["decrypt", str(encs[0]), str(rcp)])
    assert (tmp_path / "f0.txt.dec.tmp").read_bytes() == plains[0]


def test_cli_state_save_failure_keeps_key_and_cleans_up(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 1)
    before = (rcp / "recipient.json").read_bytes()
    with monkeypatch.context() as m:
        _fail_replace_for(m, "recipient.json")
        with pytest.raises(SystemExit, match="disk error"):
            main.main(["decrypt", str(encs[0]), str(rcp)])
    assert (rcp / "recipient.json").read_bytes() == before
    assert not list(tmp_path.glob("*.dec*"))  # no plaintext left behind
    main.main(["decrypt", str(encs[0]), str(rcp)])  # retry works: the key was not destroyed
    assert encs[0].with_suffix(".dec").read_bytes() == plains[0]


def test_cli_refuses_files_not_signed_by_the_sender(tmp_path: Path, fast_scrypt: None) -> None:
    """The recipient holds ratchet keys but not the signing key: it cannot forge files."""
    import io

    import main
    from container import write_stream
    from ratchet import RecipientState

    _, rcp, _encs, _ = _cli_setup(tmp_path, 1)
    state_before = (rcp / "recipient.json").read_bytes()
    recipient_state, _ = main._load_recipient(rcp, "recipient-pw")
    key0 = recipient_state.candidate(0)  # the recipient does know the epoch-0 key...
    assert isinstance(recipient_state, RecipientState)
    out = io.BytesIO()
    write_stream(io.BytesIO(b"forged by the recipient"), out, key0, 0, 23, Ed25519PrivateKey.generate())
    forged = tmp_path / "forged.afkm"
    forged.write_bytes(out.getvalue())  # ...and can build a well-formed file, but not sign it
    with pytest.raises(SystemExit, match="Signature verification failed"):
        main.main(["decrypt", str(forged), str(rcp)])
    assert (rcp / "recipient.json").read_bytes() == state_before
    assert not (tmp_path / "forged.dec").exists()


def test_cli_verify_checks_origin_without_touching_state(
    tmp_path: Path, fast_scrypt: None, capsys: pytest.CaptureFixture[str]
) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 1)
    before = (rcp / "recipient.json").read_bytes()
    capsys.readouterr()
    main.main(["verify", str(encs[0]), str(rcp)])
    assert "signature and Merkle root OK (epoch 0, 1 segment(s))" in capsys.readouterr().out
    assert (rcp / "recipient.json").read_bytes() == before  # nothing consumed
    good = encs[0].read_bytes()
    tampered = bytearray(good)
    tampered[70] ^= 1
    encs[0].write_bytes(bytes(tampered))
    with pytest.raises(SystemExit, match="Merkle"):
        main.main(["verify", str(encs[0]), str(rcp)])
    encs[0].write_bytes(good)
    main.main(["decrypt", str(encs[0]), str(rcp)])  # still decryptable afterwards
    assert encs[0].with_suffix(".dec").read_bytes() == plains[0]


def test_cli_refuses_unsigned_v1_and_old_key_files(tmp_path: Path, fast_scrypt: None) -> None:
    import json

    import main
    from keystore import seal

    _, rcp, encs, _ = _cli_setup(tmp_path, 1)
    legacy = tmp_path / "old.afkm"
    legacy.write_bytes(b"AFKM1\x00" + encs[0].read_bytes()[6:])
    with pytest.raises(SystemExit, match="Unsigned AFKM1"):
        main.main(["decrypt", str(legacy), str(rcp)])
    # key files written by 0.2.0 have no signing key / sender public key
    old_snd, old_rcp = tmp_path / "old_s", tmp_path / "old_r"
    old_snd.mkdir()
    old_rcp.mkdir()
    (old_snd / "state.json").write_bytes(seal(json.dumps({"epoch": 0, "key": "00" * 32}).encode(), "sender-pw"))
    d = {"next": 0, "key": "00" * 32, "skipped": {}}
    (old_rcp / "recipient.json").write_bytes(seal(json.dumps(d).encode(), "recipient-pw"))
    f = tmp_path / "x.txt"
    f.write_bytes(b"x")
    with pytest.raises(SystemExit, match="older version"):
        main.main(["encrypt", str(f), str(old_snd)])
    with pytest.raises(SystemExit, match="older version"):
        main.main(["decrypt", str(encs[0]), str(old_rcp)])


def test_init_prints_the_sender_key_fingerprint(
    tmp_path: Path, fast_scrypt: None, capsys: pytest.CaptureFixture[str]
) -> None:
    import hashlib

    import main

    main.main(["init", str(tmp_path / "s"), str(tmp_path / "r")])
    _, pub = main._load_recipient(tmp_path / "r", "recipient-pw")
    raw = pub.public_bytes_raw()
    assert f"fingerprint: {hashlib.sha256(raw).hexdigest()[:32]}" in capsys.readouterr().out


def test_write_atomic_cleans_up_and_is_private(tmp_path: Path) -> None:
    import keystore

    target = tmp_path / "k.json"
    keystore.write_atomic(target, b"x")
    assert target.read_bytes() == b"x"
    if os.name == "posix":
        assert target.stat().st_mode & 0o077 == 0
    bad = tmp_path / "missing" / "k.json"
    with pytest.raises(OSError):
        keystore.write_atomic(bad, b"x")
    assert not list(tmp_path.glob("*.tmp"))


def test_dir_lock_is_exclusive(tmp_path: Path) -> None:
    import keystore

    with keystore.dir_lock(tmp_path), pytest.raises(ValueError, match="in use"), keystore.dir_lock(tmp_path):
        pass
    with keystore.dir_lock(tmp_path):
        pass


def test_failed_encrypt_gives_epoch_back(tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch) -> None:
    import main as m

    s, r = tmp_path / "s", tmp_path / "r"
    m.main(["init", str(s), str(r)])
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello")

    def boom(*a: object, **k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(m, "write_stream", boom)
    with pytest.raises(OSError):
        m.cli_encrypt(f, s, os.environ["AFKM_SENDER_PASSWORD"])
    st, _ = m._load_sender(s, os.environ["AFKM_SENDER_PASSWORD"])
    assert st.epoch == 0


def test_missing_argument_prints_usage(capsys: pytest.CaptureFixture[str]) -> None:
    import main as m

    with pytest.raises(SystemExit) as e:
        m.main(["decrypt"])
    assert "usage" in str(e.value)


def test_recipient_state_rejects_too_many_skipped() -> None:
    from ratchet import MAX_SKIPPED_KEYS, RecipientState

    n = MAX_SKIPPED_KEYS + 1
    d = {"next": n + 1, "key": "00" * 32, "skipped": {str(i): "00" * 32 for i in range(n)}}
    with pytest.raises(ValueError):
        RecipientState.from_dict(d)


def test_rotation_roundtrip(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, rcp, encs, plains = _cli_setup(tmp_path, 2)
    rot = tmp_path / "rot.afkmrot"
    main.main(["rotate-key", str(snd), str(rot)])
    # Not accepted yet: files from the new key are refused, old ones still work.
    f = tmp_path / "new.txt"
    f.write_bytes(b"after rotation")
    main.main(["encrypt", str(f), str(snd)])
    with pytest.raises(SystemExit, match="Signature"):
        main.main(["decrypt", str(tmp_path / "new.txt.afkm"), str(rcp)])
    main.main(["decrypt", str(encs[0]), str(rcp)])
    assert encs[0].with_suffix(".dec").read_bytes() == plains[0]
    main.main(["accept-rotation", str(rot), str(rcp)])
    main.main(["decrypt", str(tmp_path / "new.txt.afkm"), str(rcp)])
    assert (tmp_path / "new.txt.dec").read_bytes() == b"after rotation"
    # Old-key files are now refused; the rotation cannot be replayed.
    with pytest.raises(SystemExit, match="Signature"):
        main.main(["decrypt", str(encs[1]), str(rcp)])
    with pytest.raises(SystemExit, match="trusted"):
        main.main(["accept-rotation", str(rot), str(rcp)])


def test_rotation_rejects_forgery_and_garbage() -> None:
    import rotation

    old, other, new = (Ed25519PrivateKey.generate() for _ in range(3))
    blob = rotation.make(old, new.public_key())
    assert rotation.verify(blob, old.public_key()).public_bytes_raw() == new.public_key().public_bytes_raw()
    with pytest.raises(ValueError, match="trusted"):
        rotation.verify(blob, other.public_key())
    with pytest.raises(ValueError, match="trusted"):  # swapped successor
        rotation.verify(blob[:8] + other.public_key().public_bytes_raw() + blob[40:], old.public_key())
    with pytest.raises(ValueError, match="Not an AFKM"):
        rotation.verify(b"junk", old.public_key())
    with pytest.raises(ValueError, match="Not an AFKM"):
        rotation.verify(blob[:-1], old.public_key())


def test_rotate_key_failure_keeps_old_key(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    before = (snd / "state.json").read_bytes()
    with pytest.raises(SystemExit):
        main.main(["rotate-key", str(snd), str(tmp_path / "nodir" / "rot")])
    assert (snd / "state.json").read_bytes() == before


def test_revocation_flow(tmp_path: Path, fast_scrypt: None) -> None:
    import shutil

    import main

    snd, rcp, encs, _ = _cli_setup(tmp_path, 2)
    stolen = tmp_path / "stolen"
    shutil.copytree(snd, stolen)  # the attacker's copy of the sender directory
    cert = tmp_path / "cert.afkmrev"
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(cert)])
    # The thief cannot revoke: the revocation key is not in the sender directory.
    assert not (snd / "revocation.json").exists()
    main.main(["decrypt", str(encs[0]), str(rcp)])  # in-transit file, decrypted before applying
    main.main(["accept-revocation", str(cert), str(rcp)])
    # The attacker signs with the stolen key: refused.
    f = tmp_path / "evil.txt"
    f.write_bytes(b"forged")
    main.main(["encrypt", str(f), str(stolen)])
    with pytest.raises(SystemExit, match="Signature"):
        main.main(["decrypt", str(tmp_path / "evil.txt.afkm"), str(rcp)])
    # Old legit files (old chain, old key) are refused too; the new chain works from epoch 0.
    with pytest.raises(SystemExit, match="Signature"):
        main.main(["decrypt", str(encs[1]), str(rcp)])
    g = tmp_path / "good.txt"
    g.write_bytes(b"after revocation")
    main.main(["encrypt", str(g), str(snd)])
    main.main(["decrypt", str(tmp_path / "good.txt.afkm"), str(rcp)])
    assert (tmp_path / "good.txt.dec").read_bytes() == b"after revocation"
    # The certificate cannot be replayed.
    with pytest.raises(SystemExit, match="already applied"):
        main.main(["accept-revocation", str(cert), str(rcp)])


def test_revocation_rejects_bad_inputs(tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch) -> None:
    import main
    import revocation

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    cert = tmp_path / "cert"
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(cert)])
    blob = cert.read_bytes()
    before = (rcp / "recipient.json").read_bytes()
    monkeypatch.setenv("AFKM_TRANSFER_PASSWORD", "wrong")
    with pytest.raises(SystemExit, match="[Ww]rong password"):
        main.main(["accept-revocation", str(cert), str(rcp)])
    monkeypatch.setenv("AFKM_TRANSFER_PASSWORD", "transfer-pw")
    forged = rcp.parent / "forged"
    forged.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    with pytest.raises(SystemExit, match="revocation key"):
        main.main(["accept-revocation", str(forged), str(rcp)])
    junk = rcp.parent / "junk"
    junk.write_bytes(b"junk")
    with pytest.raises(SystemExit, match="Not an AFKM"):
        main.main(["accept-revocation", str(junk), str(rcp)])
    # A certificate made with another revocation key is refused.
    other = Ed25519PrivateKey.generate()
    _, cur = main._load_recipient(rcp, "recipient-pw")
    new = Ed25519PrivateKey.generate().public_key()
    forged.write_bytes(revocation.make(other, cur, new, os.urandom(32), "transfer-pw", 1))
    with pytest.raises(SystemExit, match="revocation key"):
        main.main(["accept-revocation", str(forged), str(rcp)])
    assert (rcp / "recipient.json").read_bytes() == before
    with pytest.raises(SystemExit, match="usage"):
        main.main(["accept-revocation"])


def test_decrypt_and_rotation_keep_revocation_key(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 1)
    rot = tmp_path / "rot"
    main.main(["rotate-key", str(snd), str(rot)])
    main.main(["accept-rotation", str(rot), str(rcp)])
    _, _, rev = main._load_recipient_full(rcp, "recipient-pw")
    assert rev is not None
    # revocation still works after a rotation
    cert = tmp_path / "cert"
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(cert)])
    main.main(["accept-revocation", str(cert), str(rcp)])


def test_revocation_unavailable_on_old_key_files(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    st, pub, _ = main._load_recipient_full(rcp, "recipient-pw")
    main._save_recipient(rcp, st, pub, "recipient-pw")  # no revocation key, like 0.4.0 files
    cert = tmp_path / "cert"
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(cert)])
    with pytest.raises(SystemExit, match="No revocation key"):
        main.main(["accept-revocation", str(cert), str(rcp)])


def test_revocation_key_rotation(tmp_path: Path, fast_scrypt: None) -> None:
    import keystore
    import main
    import revocation

    snd, rcp, _, _ = _cli_setup(tmp_path, 1)
    revdir = tmp_path / "revocation"
    rot = tmp_path / "rrot"
    old_key = Ed25519PrivateKey.from_private_bytes(
        keystore.unseal((revdir / "revocation.json").read_bytes(), "revocation-pw")
    )
    _, cur = main._load_recipient(rcp, "recipient-pw")
    old_cert = tmp_path / "old.afkmrev"  # made with the OLD revocation key
    old_cert.write_bytes(
        revocation.make(old_key, cur, Ed25519PrivateKey.generate().public_key(), os.urandom(32), "transfer-pw", 1)
    )
    main.main(["init", str(tmp_path / "s2"), str(tmp_path / "r2"), str(tmp_path / "rev2")])
    main.main(["rotate-revocation", str(revdir), str(rot)])
    main.main(["accept-revocation-rotation", str(rot), str(rcp)])
    # a signing-key rotation file cannot be used for the revocation key, nor the reverse
    srot = tmp_path / "srot"
    main.main(["rotate-key", str(tmp_path / "s2"), str(srot)])
    with pytest.raises(SystemExit, match="Not an AFKM"):
        main.main(["accept-revocation-rotation", str(srot), str(rcp)])
    with pytest.raises(SystemExit, match="Not an AFKM"):
        main.main(["accept-rotation", str(rot), str(rcp)])
    # the rotation cannot be replayed
    with pytest.raises(SystemExit, match="trusted"):
        main.main(["accept-revocation-rotation", str(rot), str(rcp)])
    # a certificate from the old revocation key is now refused; the new key works
    with pytest.raises(SystemExit, match="revocation key"):
        main.main(["accept-revocation", str(old_cert), str(rcp)])
    cert = tmp_path / "new.afkmrev"
    main.main(["revoke", str(snd), str(revdir), str(cert)])
    main.main(["accept-revocation", str(cert), str(rcp)])



def test_rotate_revocation_failure_keeps_old_key(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _cli_setup(tmp_path, 0)
    revdir = tmp_path / "revocation"
    before = (revdir / "revocation.json").read_bytes()
    with pytest.raises(SystemExit):
        main.main(["rotate-revocation", str(revdir), str(tmp_path / "nodir" / "x")])
    assert (revdir / "revocation.json").read_bytes() == before
    with pytest.raises(SystemExit, match="usage"):
        main.main(["accept-revocation-rotation"])


def test_revocation_works_after_attacker_rotation(tmp_path: Path, fast_scrypt: None) -> None:
    import shutil

    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    stolen = tmp_path / "stolen"
    shutil.copytree(snd, stolen)
    # The attacker, holding the stolen signing key, rotates the recipient to his own key.
    atk = tmp_path / "atk.rot"
    main.main(["rotate-key", str(stolen), str(atk)])
    main.main(["accept-rotation", str(atk), str(rcp)])
    # The legitimate revocation still applies, whatever signing key is trusted now.
    cert = tmp_path / "cert"
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(cert)])
    main.main(["accept-revocation", str(cert), str(rcp), "--force"])
    f = tmp_path / "ok.txt"
    f.write_bytes(b"legit")
    main.main(["encrypt", str(f), str(snd)])
    main.main(["decrypt", str(tmp_path / "ok.txt.afkm"), str(rcp)])
    # Replay of the old certificate (rollback attempt) is refused.
    with pytest.raises(SystemExit, match="already applied"):
        main.main(["accept-revocation", str(cert), str(rcp)])


def test_revocation_generation_increases(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    c1, c2 = tmp_path / "c1", tmp_path / "c2"
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(c1)])
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(c2)])
    main.main(["accept-revocation", str(c2), str(rcp), "--force"])  # skipping c1 is fine
    with pytest.raises(SystemExit, match="already applied"):
        main.main(["accept-revocation", str(c1), str(rcp)])  # older: refused


def test_certificate_removed_if_state_save_fails(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)

    def boom(*a: object, **k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(main, "_save_sender", boom)
    for cmd, out in (("rotate-key", "r1"), ("revoke", "r2")):
        args = [cmd, str(snd), str(tmp_path / "revocation" if cmd == "revoke" else tmp_path / out)]
        if cmd == "revoke":
            args.append(str(tmp_path / out))
        with pytest.raises(SystemExit, match="disk full"):
            main.main(args)
        assert not (tmp_path / out).exists()


def test_decrypt_refuses_to_overwrite(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _, rcp, encs, _ = _cli_setup(tmp_path, 1)
    encs[0].with_suffix(".dec").write_bytes(b"precious")
    before = (rcp / "recipient.json").read_bytes()
    with pytest.raises(SystemExit, match="already exists"):
        main.main(["decrypt", str(encs[0]), str(rcp)])
    assert encs[0].with_suffix(".dec").read_bytes() == b"precious"
    assert (rcp / "recipient.json").read_bytes() == before  # no key burned


def test_unknown_command_prints_usage() -> None:
    import main

    with pytest.raises(SystemExit, match="usage"):
        main.main(["encrpyt", "secret.txt"])


def test_unseal_reports_corrupt_fields() -> None:
    import json

    import keystore

    blob = keystore.seal(b"x", "pw")
    d = json.loads(blob)
    d["salt"] = "zz"
    with pytest.raises(ValueError, match="Not a password-protected"):
        keystore.unseal(json.dumps(d).encode(), "pw")
    d = json.loads(blob)
    d["n"] = 2**20
    with pytest.raises(ValueError, match="Invalid scrypt cost"):
        keystore.unseal(json.dumps(d).encode(), "pw")


def test_recipient_state_rejects_bad_generation() -> None:
    from ratchet import RecipientState

    d = {"next": 0, "key": "00" * 32, "skipped": {}, "generation": -1}
    with pytest.raises(ValueError):
        RecipientState.from_dict(d)


def test_encrypt_refuses_to_overwrite_and_keeps_epoch(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, _, encs, _ = _cli_setup(tmp_path, 1)
    before = (snd / "state.json").read_bytes()
    with pytest.raises(SystemExit, match="already exists"):
        main.main(["encrypt", str(tmp_path / "f0.txt"), str(snd)])
    assert (snd / "state.json").read_bytes() == before  # no epoch consumed
    assert encs[0].exists()


def test_existing_certificate_is_never_overwritten_or_deleted(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    revdir = tmp_path / "revocation"
    for cmd, args in (
        ("rotate-key", [str(snd)]),
        ("revoke", [str(snd), str(revdir)]),
        ("rotate-revocation", [str(revdir)]),
    ):
        out = tmp_path / f"{cmd}.out"
        out.write_bytes(b"keep me")
        with pytest.raises(SystemExit, match="already exists"):
            main.main([cmd, *args, str(out)])
        assert out.read_bytes() == b"keep me"


def test_revoke_with_same_directory_for_both(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    (snd / "revocation.json").write_bytes((tmp_path / "revocation" / "revocation.json").read_bytes())
    main.main(["revoke", str(snd), str(snd), str(tmp_path / "c")])  # one lock, not two
    assert (tmp_path / "c").exists()


def test_init_rolls_back_on_failure(tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch) -> None:
    import keystore
    import main

    real = keystore.write_atomic
    calls: list[Path] = []

    def flaky(path: Path, data: bytes, *, exclusive: bool = False) -> None:
        calls.append(path)
        if path.name == "revocation.json":
            raise OSError("disk full")
        real(path, data, exclusive=exclusive)

    monkeypatch.setattr(main, "write_atomic", flaky)
    monkeypatch.setattr(keystore, "write_atomic", flaky)
    args = ["init", str(tmp_path / "s"), str(tmp_path / "r"), str(tmp_path / "rev")]
    with pytest.raises(SystemExit, match="disk full"):
        main.main(args)
    assert not list(tmp_path.glob("*/*.json"))
    monkeypatch.setattr(main, "write_atomic", real)
    main.main(args)  # a retry now works


def test_no_password_available_gives_clean_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import getpass

    import main

    monkeypatch.delenv("AFKM_RECIPIENT_PASSWORD", raising=False)

    def eof(*a: object) -> str:
        raise EOFError

    monkeypatch.setattr(getpass, "getpass", eof)
    with pytest.raises(SystemExit, match="no password"):
        main.main(["verify", str(tmp_path / "x.afkm"), str(tmp_path)])


def test_corrupt_state_is_not_reported_as_old_version(tmp_path: Path, fast_scrypt: None) -> None:
    import json

    import keystore
    import main

    _, rcp, _, _ = _cli_setup(tmp_path, 0)
    d = json.loads(keystore.unseal((rcp / "recipient.json").read_bytes(), "recipient-pw"))
    d["revocation_pub"] = "zz"
    (rcp / "recipient.json").write_bytes(keystore.seal(json.dumps(d).encode(), "recipient-pw"))
    with pytest.raises(SystemExit, match="invalid"):
        main.main(["verify", str(tmp_path / "x.afkm"), str(rcp)])
    del d["sender_pub"]
    (rcp / "recipient.json").write_bytes(keystore.seal(json.dumps(d).encode(), "recipient-pw"))
    with pytest.raises(SystemExit, match="older version"):
        main.main(["verify", str(tmp_path / "x.afkm"), str(rcp)])


def test_accept_revocation_warns_on_different_revoked_key(
    tmp_path: Path, fast_scrypt: None, capsys: pytest.CaptureFixture[str]
) -> None:
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    c1, c2 = tmp_path / "c1", tmp_path / "c2"
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(c1)])
    main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(c2)])  # revokes K1, not K0
    capsys.readouterr()
    before = (rcp / "recipient.json").read_bytes()
    with pytest.raises(SystemExit, match="--force") as exc:
        main.main(["accept-revocation", str(c2), str(rcp)])
    assert (rcp / "recipient.json").read_bytes() == before  # refused BEFORE anything changed
    # Both keys are shown as the same kind of fingerprint, so they can be compared.
    import re

    fps = re.findall(r"\(([0-9a-f]{32})\)", str(exc.value))
    assert len(fps) == 2 and fps[0] != fps[1]
    main.main(["accept-revocation", str(c2), str(rcp), "--force"])
    out = capsys.readouterr().out
    assert "WARNING" in out and fps[0] in out


def test_accept_revocation_force_without_file_shows_usage(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    with pytest.raises(SystemExit, match="accept-revocation"):
        main.main(["accept-revocation", "--force"])


def test_decrypt_missing_source_leaves_no_tmp(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _, rcp, _, _ = _cli_setup(tmp_path, 0)
    missing = tmp_path / "missing.afkm"
    with pytest.raises(SystemExit):
        main.main(["decrypt", str(missing), str(rcp)])
    assert not list(tmp_path.glob("missing*.tmp")) and not (tmp_path / "missing.dec").exists()


def test_missing_key_directory_message(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    with pytest.raises(SystemExit, match="key directory not found"):
        main.main(["decrypt", str(tmp_path / "x.afkm"), str(tmp_path / "nope")])


def test_init_checks_before_prompting(tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch) -> None:
    import getpass

    import main

    _cli_setup(tmp_path, 0)
    for v in ("SENDER", "RECIPIENT", "REVOCATION"):
        monkeypatch.delenv(f"AFKM_{v}_PASSWORD")

    def no_prompt(*a: object) -> str:
        raise AssertionError("prompted although the keys exist")

    monkeypatch.setattr(getpass, "getpass", no_prompt)
    args = ["init", str(tmp_path / "sender"), str(tmp_path / "recipient"), str(tmp_path / "revocation")]
    with pytest.raises(SystemExit, match="already initialised"):
        main.main(args)


def test_init_rollback_only_removes_its_own_files(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, rcp, rev = tmp_path / "s", tmp_path / "r", tmp_path / "rev"
    for d in (snd, rcp, rev):
        d.mkdir()
    import keystore

    with keystore.dir_lock(rev), pytest.raises(SystemExit, match="in use"):  # another init holds a lock
        main.main(["init", str(snd), str(rcp), str(rev)])
    assert not list(tmp_path.glob("*/*.json"))


def test_sender_state_validation(tmp_path: Path, fast_scrypt: None) -> None:
    import json

    import keystore
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    good = json.loads(keystore.unseal((snd / "state.json").read_bytes(), "sender-pw"))
    for field, bad in (("epoch", -1), ("epoch", True), ("epoch", 2**32), ("key", "00" * 31), ("generation", -1)):
        d = {**good, field: bad}
        (snd / "state.json").write_bytes(keystore.seal(json.dumps(d).encode(), "sender-pw"))
        with pytest.raises(ValueError, match="invalid"):
            main._load_sender(snd, "sender-pw")


def test_keyboard_interrupt_after_publish_does_not_give_epoch_back(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    f = tmp_path / "a.txt"
    f.write_bytes(b"data")

    def interrupt(path: Path) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "fsync_dir", interrupt)  # called right after the file is published
    with pytest.raises(KeyboardInterrupt):
        main.cli_encrypt(f, snd, "sender-pw")
    assert (tmp_path / "a.txt.afkm").exists()
    st, _ = main._load_sender(snd, "sender-pw")
    assert st.epoch == 1  # NOT rolled back: the epoch 0 key is used by the published file


def test_keyboard_interrupt_during_state_save_keeps_plaintext(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 1)
    real = main._save_recipient

    def save_then_interrupt(*a: object, **k: object) -> None:
        real(*a, **k)  # type: ignore[arg-type]  # the key is now destroyed on disk
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "_save_recipient", save_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        main.cli_decrypt(encs[0], rcp, "recipient-pw")
    assert (tmp_path / "f0.txt.dec.tmp").read_bytes() == plains[0]


def test_directory_fsync_failure_is_not_a_write_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import keystore

    if os.name != "posix":
        pytest.skip("directory fsync is POSIX only")

    def refuse(fd: int) -> None:
        raise OSError("EINVAL")

    monkeypatch.setattr(os, "fsync", lambda fd: None)
    keystore.write_atomic(tmp_path / "k", b"x")
    monkeypatch.setattr(os, "fsync", refuse)
    keystore.fsync_dir(tmp_path)  # must not raise


def test_exclusive_write_never_overwrites(tmp_path: Path) -> None:
    import keystore

    target = tmp_path / "cert"
    keystore.write_atomic(target, b"first", exclusive=True)
    with pytest.raises(FileExistsError):
        keystore.write_atomic(target, b"second", exclusive=True)
    assert target.read_bytes() == b"first"
    assert not list(tmp_path.glob("*.tmp"))
    keystore.write_atomic(target, b"third")  # the default mode still replaces
    assert target.read_bytes() == b"third"


def test_non_json_key_payload_is_reported_as_invalid(tmp_path: Path, fast_scrypt: None) -> None:
    import keystore
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    (snd / "state.json").write_bytes(keystore.seal(b"not json", "sender-pw"))
    with pytest.raises(ValueError, match="invalid"):
        main._load_sender(snd, "sender-pw")
    (rcp / "recipient.json").write_bytes(keystore.seal(b"\xff\xfe", "recipient-pw"))
    with pytest.raises(ValueError, match="invalid"):
        main._load_recipient_full(rcp, "recipient-pw")


def test_decrypt_does_not_overwrite_a_file_that_appears_meanwhile(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 1)
    out = encs[0].with_suffix(".dec")
    real = main._save_recipient

    def save_then_create(*a: object, **k: object) -> None:
        real(*a, **k)  # type: ignore[arg-type]
        out.write_bytes(b"someone else's file")  # appears after the existence check

    monkeypatch.setattr(main, "_save_recipient", save_then_create)
    with pytest.raises(SystemExit, match="appeared while decrypting"):
        main.main(["decrypt", str(encs[0]), str(rcp)])
    assert out.read_bytes() == b"someone else's file"
    assert (tmp_path / "f0.txt.dec.tmp").read_bytes() == plains[0]


def test_publish_exclusive_falls_back_without_hard_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import keystore

    if os.name != "posix":
        pytest.skip("os.link is the POSIX path")

    def no_links(src: object, dst: object) -> None:
        raise PermissionError("no hard links on this filesystem")

    monkeypatch.setattr(os, "link", no_links)
    tmp, dst = tmp_path / "a.tmp", tmp_path / "a"
    tmp.write_bytes(b"x")
    keystore.publish_exclusive(tmp, dst)
    assert dst.read_bytes() == b"x"
    tmp.write_bytes(b"y")
    with pytest.raises(FileExistsError):
        keystore.publish_exclusive(tmp, dst)
    assert dst.read_bytes() == b"x"


def test_interrupt_during_publish_does_not_give_epoch_back(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    f = tmp_path / "a.txt"
    f.write_bytes(b"data")
    from keystore import publish_exclusive as real

    def publish_then_interrupt(tmp: Path, dst: Path) -> None:
        real(tmp, dst)
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "publish_exclusive", publish_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        main.cli_encrypt(f, snd, "sender-pw")
    assert main._load_sender(snd, "sender-pw")[0].epoch == 1  # skipped, never reused


def test_epoch_counter_exhaustion_is_refused_before_saving(tmp_path: Path, fast_scrypt: None) -> None:
    import main
    from ratchet import RatchetState

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    st, signer = main._load_sender(snd, "sender-pw")
    main._save_sender(snd, RatchetState(2**32 - 1, st.key), signer, "sender-pw")
    f = tmp_path / "a.txt"
    f.write_bytes(b"x")
    before = (snd / "state.json").read_bytes()
    with pytest.raises(SystemExit, match="exhausted"):
        main.main(["encrypt", str(f), str(snd)])
    assert (snd / "state.json").read_bytes() == before  # still loadable


def test_default_output_names_do_not_collide(tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    stamps = iter(["20260101-000000", "20260101-000001"])
    monkeypatch.setattr(main, "_stamp", lambda: next(stamps))
    main.main(["rotate-key", str(snd)])
    main.main(["rotate-key", str(snd)])  # a second rotation no longer needs a manual cleanup
    assert len(list(snd.glob("rotation-*.afkmrot"))) == 2


def test_container_identifies_format_before_size(tmp_path: Path) -> None:
    import io

    from container import verify_stream

    pub = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(ValueError, match="Unsigned AFKM1"):
        verify_stream(io.BytesIO(b"AFKM1\x00" + b"\x00" * 20), pub)
    with pytest.raises(ValueError, match="Not an AFKM"):
        verify_stream(io.BytesIO(b"hello"), pub)
    with pytest.raises(ValueError, match="Truncated"):
        verify_stream(io.BytesIO(b"AFKM2\x00" + b"\x00" * 20), pub)


def test_failed_fallback_publish_leaves_no_placeholder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import keystore

    if os.name != "posix":
        pytest.skip("os.link is the POSIX path")

    def no_links(src: object, dst: object) -> None:
        raise PermissionError("no hard links")

    def broken_replace(src: object, dst: object) -> None:
        raise OSError("io error")

    monkeypatch.setattr(os, "link", no_links)
    monkeypatch.setattr(os, "replace", broken_replace)
    tmp, dst = tmp_path / "a.tmp", tmp_path / "a"
    tmp.write_bytes(b"x")
    with pytest.raises(OSError, match="io error"):
        keystore.publish_exclusive(tmp, dst)
    assert not dst.exists()


def test_rollback_failure_keeps_the_original_error(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    f = tmp_path / "a.txt"
    f.write_bytes(b"x")
    real = main._save_sender
    calls: list[int] = []

    def save(*a: object, **k: object) -> None:
        calls.append(1)
        if len(calls) > 1:  # the rollback write fails too
            raise OSError("rollback disk full")
        real(*a, **k)  # type: ignore[arg-type]

    def broken_stream(*a: object, **k: object) -> None:
        raise OSError("original failure")

    monkeypatch.setattr(main, "_save_sender", save)
    monkeypatch.setattr(main, "write_stream", broken_stream)
    with pytest.raises(SystemExit, match="original failure"):
        main.main(["encrypt", str(f), str(snd)])
    assert "skipped" in capsys.readouterr().err


def test_lock_error_is_not_always_reported_as_contention(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno

    import keystore

    if os.name != "posix":
        pytest.skip("fcntl is POSIX only")
    import fcntl

    def no_locking(fd: int, op: int) -> None:
        raise OSError(errno.ENOLCK, "No locks available")

    monkeypatch.setattr(fcntl, "flock", no_locking)
    with pytest.raises(ValueError, match="cannot lock"), keystore.dir_lock(tmp_path):
        pass


def test_old_recipient_file_without_next_suggests_init(tmp_path: Path, fast_scrypt: None) -> None:
    import json

    import keystore
    import main

    _, rcp, _, _ = _cli_setup(tmp_path, 0)
    d = json.loads(keystore.unseal((rcp / "recipient.json").read_bytes(), "recipient-pw"))
    del d["next"]
    (rcp / "recipient.json").write_bytes(keystore.seal(json.dumps(d).encode(), "recipient-pw"))
    with pytest.raises(ValueError, match="older version"):
        main._load_recipient_full(rcp, "recipient-pw")


def test_rotate_revocation_requires_the_directory() -> None:
    import main

    with pytest.raises(SystemExit, match="usage"):
        main.main(["rotate-revocation"])


def test_revocation_counter_exhaustion_is_a_clear_error(tmp_path: Path, fast_scrypt: None) -> None:
    import main
    from ratchet import RatchetState

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    st, signer = main._load_sender(snd, "sender-pw")
    main._save_sender(snd, RatchetState(0, st.key, 2**32 - 1), signer, "sender-pw")
    with pytest.raises(SystemExit, match="exhausted"):
        main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(tmp_path / "c")])
    assert not (tmp_path / "c").exists()


def test_unseal_rejects_non_finite_cost(tmp_path: Path) -> None:
    import keystore

    for n in ("Infinity", "1e999", "NaN"):
        blob = f'{{"v": 1, "kdf": "scrypt", "n": {n}, "salt": "00", "nonce": "00", "ct": "00"}}'.encode()
        with pytest.raises(ValueError, match="Not a password-protected"):
            keystore.unseal(blob, "pw")


def test_decrypt_interrupted_state_save_keeps_key_and_no_stale_tmp(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 1)

    def boom(*a: object, **k: object) -> None:
        raise KeyboardInterrupt

    real = main._save_recipient
    main._save_recipient = boom
    try:
        with pytest.raises(SystemExit):
            main.main(["decrypt", str(encs[0]), str(rcp)])
    finally:
        main._save_recipient = real
    assert not list(tmp_path.glob("*.tmp"))  # the key is still stored: nothing to keep
    main.main(["decrypt", str(encs[0]), str(rcp)])  # so a retry works
    assert (tmp_path / "f0.txt.dec").read_bytes() == plains[0]


def test_decrypt_publish_failure_says_where_plaintext_is(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    _, rcp, encs, plains = _cli_setup(tmp_path, 1)

    def full(*a: object, **k: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(main, "publish_exclusive", full)
    with pytest.raises(SystemExit, match="plaintext is kept in"):
        main.main(["decrypt", str(encs[0]), str(rcp)])
    assert (tmp_path / "f0.txt.dec.tmp").read_bytes() == plains[0]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_init_creates_private_directories(tmp_path: Path, fast_scrypt: None) -> None:
    _cli_setup(tmp_path, 0)
    for d in ("sender", "recipient", "revocation"):
        assert (tmp_path / d).stat().st_mode & 0o777 == 0o700


def test_encrypt_refuses_existing_tmp_without_touching_it(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello")
    tmp = tmp_path / "a.txt.afkm.tmp"
    tmp.write_bytes(b"mine")
    before = (snd / "state.json").read_bytes()
    with pytest.raises(SystemExit, match="already exists"):
        main.main(["encrypt", str(f), str(snd)])
    assert tmp.read_bytes() == b"mine"
    assert (snd / "state.json").read_bytes() == before  # no epoch consumed
    tmp.unlink()
    main.main(["encrypt", str(f), str(snd)])
    main.main(["decrypt", str(tmp_path / "a.txt.afkm"), str(rcp)])
    assert (tmp_path / "a.txt.dec").read_bytes() == b"hello"


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_encrypt_does_not_follow_planted_symlink(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"precious")
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello")
    (tmp_path / "a.txt.afkm.tmp").symlink_to(victim)
    with pytest.raises(SystemExit, match="already exists"):
        main.main(["encrypt", str(f), str(snd)])
    assert victim.read_bytes() == b"precious"


def test_accept_rotation_rejects_wrong_size_and_noop(tmp_path: Path, fast_scrypt: None) -> None:
    import main
    import rotation

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    big = tmp_path / "big.afkmrot"
    big.write_bytes(b"\0" * 10_000)
    before = (rcp / "recipient.json").read_bytes()
    with pytest.raises(SystemExit, match="not a valid file"):
        main.main(["accept-rotation", str(big), str(rcp)])
    _, signer = main._load_sender(snd, "sender-pw")
    noop = tmp_path / "noop.afkmrot"
    noop.write_bytes(rotation.make(signer, signer.public_key()))
    with pytest.raises(SystemExit, match="does not change"):
        main.main(["accept-rotation", str(noop), str(rcp)])
    assert (rcp / "recipient.json").read_bytes() == before


def test_accept_revocation_rejects_oversized_file(tmp_path: Path, fast_scrypt: None) -> None:
    import main
    import revocation

    _, rcp, _, _ = _cli_setup(tmp_path, 0)
    big = tmp_path / "big.afkmrev"
    big.write_bytes(b"\0" * (revocation.MAX_SIZE + 1))
    with pytest.raises(SystemExit, match="not a valid file"):
        main.main(["accept-revocation", str(big), str(rcp)])


def _interrupt_state_save(m: object, monkeypatch: pytest.MonkeyPatch, *, after_replace: bool) -> None:
    """Make the next sender-state save raise KeyboardInterrupt, before or after the file is replaced."""
    real = m._save_sender  # type: ignore[attr-defined]

    def boom(*a: object, **k: object) -> None:
        if after_replace:
            real(*a, **k)
        raise KeyboardInterrupt

    monkeypatch.setattr(m, "_save_sender", boom)


def test_rotate_key_interrupt_before_save_removes_certificate(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, _, _, _ = _cli_setup(tmp_path, 0)
    out = tmp_path / "rot.afkmrot"
    _interrupt_state_save(main, monkeypatch, after_replace=False)
    with pytest.raises(SystemExit):
        main.main(["rotate-key", str(snd), str(out)])
    assert not out.exists()


def test_rotate_key_interrupt_after_save_keeps_certificate(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    out = tmp_path / "rot.afkmrot"
    _interrupt_state_save(main, monkeypatch, after_replace=True)
    with pytest.raises(SystemExit):
        main.main(["rotate-key", str(snd), str(out)])
    assert out.exists()  # the new key is stored: the certificate is the only way to migrate
    main.main(["accept-rotation", str(out), str(rcp)])


def test_revoke_interrupt_after_save_keeps_certificate(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    out = tmp_path / "rev.afkmrev"
    _interrupt_state_save(main, monkeypatch, after_replace=True)
    with pytest.raises(SystemExit):
        main.main(["revoke", str(snd), str(tmp_path / "revocation"), str(out)])
    assert out.exists()
    main.main(["accept-revocation", str(out), str(rcp)])


def test_verify_reports_truncation_when_count_exceeds_segments(tmp_path: Path, fast_scrypt: None) -> None:
    import io

    import container
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signer = Ed25519PrivateKey.generate()
    buf = io.BytesIO()
    container.write_stream(io.BytesIO(b"x" * 100), buf, os.urandom(32), 0, 100, signer)
    blob = bytearray(buf.getvalue())
    # Re-sign a header that promises one more segment than the file holds.
    magic, epoch, count, mroot = container._HEADER.unpack(bytes(blob[: container._HEADER.size]))
    new_hdr = container._HEADER.pack(magic, epoch, count + 1, mroot)
    blob[: container._HEADER.size] = new_hdr
    blob[-container.SIG_LEN :] = signer.sign(container.DOMAIN + new_hdr)
    with pytest.raises(ValueError, match="Truncated"):
        container.verify_stream(io.BytesIO(bytes(blob)), signer.public_key())


def test_zero_segment_container_is_refused_and_burns_no_keys(tmp_path: Path, fast_scrypt: None) -> None:
    import hashlib

    import container
    import main

    snd, rcp, _, _ = _cli_setup(tmp_path, 0)
    _, signer = main._load_sender(snd, "sender-pw")
    hdr = container._HEADER.pack(container.MAGIC, 900, 0, hashlib.sha256(b"").digest())
    forged = tmp_path / "forged.afkm"
    forged.write_bytes(hdr + signer.sign(container.DOMAIN + hdr))  # validly signed, nothing to authenticate
    before = (rcp / "recipient.json").read_bytes()
    with pytest.raises(SystemExit, match="no segment"):
        main.main(["decrypt", str(forged), str(rcp)])
    assert (rcp / "recipient.json").read_bytes() == before
    assert not list(tmp_path.glob("forged*.dec*"))


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_decrypt_refuses_dangling_symlink_tmp_and_keeps_it(tmp_path: Path, fast_scrypt: None) -> None:
    import main

    _, rcp, encs, _ = _cli_setup(tmp_path, 1)
    link = tmp_path / "f0.txt.dec.tmp"
    link.symlink_to(tmp_path / "nowhere")
    with pytest.raises(SystemExit, match="exists"):
        main.main(["decrypt", str(encs[0]), str(rcp)])
    assert link.is_symlink()


def test_decrypt_does_not_delete_tmp_it_did_not_create(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    _, rcp, encs, _ = _cli_setup(tmp_path, 1)
    tmp = tmp_path / "f0.txt.dec.tmp"
    real_lexists = os.path.lexists

    def late(p: object) -> bool:  # the foreign file appears right after the guard
        r = real_lexists(p)  # type: ignore[arg-type]
        if str(p).endswith(".dec.tmp") and not r:
            tmp.write_bytes(b"foreign")
        return r

    monkeypatch.setattr(os.path, "lexists", late)
    with pytest.raises(SystemExit):
        main.main(["decrypt", str(encs[0]), str(rcp)])
    assert tmp.read_bytes() == b"foreign"


def test_exclusive_write_keeps_foreign_tmp(tmp_path: Path) -> None:
    import keystore

    (tmp_path / "notes.tmp").write_bytes(b"mine")
    with pytest.raises(FileExistsError):
        keystore.write_atomic(tmp_path / "notes", b"x", exclusive=True)
    assert (tmp_path / "notes.tmp").read_bytes() == b"mine"
    assert not (tmp_path / "notes").exists()


def test_too_far_ahead_names_the_remedy() -> None:
    from ratchet import MAX_SKIP, RecipientState

    st = RecipientState.new(os.urandom(32))
    with pytest.raises(ValueError, match="revoke"):
        st.candidate(MAX_SKIP + 5)


def test_init_does_not_overwrite_or_delete_a_file_that_appears_meanwhile(
    tmp_path: Path, fast_scrypt: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main

    snd, rcp, rev = tmp_path / "s", tmp_path / "r", tmp_path / "rev"
    real = main._save_sender

    def appears(*a: object, **k: object) -> None:  # restored by a backup tool right after the check
        (snd / "state.json").write_bytes(b"restored")
        real(*a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(main, "_save_sender", appears)
    with pytest.raises(SystemExit):
        main.main(["init", str(snd), str(rcp), str(rev)])
    assert (snd / "state.json").read_bytes() == b"restored"
    assert not (rcp / "recipient.json").exists()  # what this run created is rolled back


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_lock_file_is_private(tmp_path: Path, fast_scrypt: None) -> None:
    _cli_setup(tmp_path, 0)
    assert (tmp_path / "sender" / ".lock").stat().st_mode & 0o777 == 0o600


def test_empty_revocation_pub_is_corrupt_not_old(tmp_path: Path, fast_scrypt: None) -> None:
    import json

    import keystore
    import main

    _, rcp, _, _ = _cli_setup(tmp_path, 0)
    d = json.loads(keystore.unseal((rcp / "recipient.json").read_bytes(), "recipient-pw"))
    d["revocation_pub"] = ""
    (rcp / "recipient.json").write_bytes(keystore.seal(json.dumps(d).encode(), "recipient-pw"))
    with pytest.raises(SystemExit, match="invalid"):
        main.main(["verify", str(tmp_path / "x.afkm"), str(rcp)])


def test_decrypt_stream_detects_file_swapped_between_passes(tmp_path: Path) -> None:
    import io

    import container
    from crypto import SEGMENT_SIZE
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signer = Ed25519PrivateKey.generate()
    key = os.urandom(32)
    data = os.urandom(3 * SEGMENT_SIZE)
    good = io.BytesIO()
    container.write_stream(io.BytesIO(data), good, key, 0, len(data), signer)
    blob = good.getvalue()
    # A second container under the SAME key and epoch (only possible after a state restore):
    # its segments pass AES-GCM at the same index and total, only the Merkle root tells them apart.
    other = io.BytesIO()
    container.write_stream(io.BytesIO(os.urandom(len(data))), other, key, 0, len(data), signer)
    head = container._HEADER.size
    swapped = blob[:head] + other.getvalue()[head : -container.SIG_LEN] + blob[-container.SIG_LEN :]
    src = io.BytesIO(blob)

    def key_for(epoch: int) -> bytes:  # called between the two passes
        src.seek(0)
        src.truncate()
        src.write(swapped)
        return key

    with pytest.raises(ValueError, match="changed while decrypting"):
        container.decrypt_stream(src, io.BytesIO(), signer.public_key(), key_for)
