"""The cred-helper.exe backend, against a stand-in that speaks the same line protocol."""

import hashlib
import json
import os
import sys
import types

import pytest

from credstore import agent, dpapi
from credstore.cli import CANARY, helper_matches_powershell, main
from credstore.core import CredError, b64d, b64e
from credstore.dpapi import Helper, PowerShell
from credstore.fido import WindowsFido
from credstore.store import Store
from tests.conftest import PASSPHRASE, FakeDPAPI, FakeFido

FAKE_HELPER = r'''
import base64, hashlib, json, os, sys, time

with open(os.environ["FAKE_HELPER_LOG"], "a") as log:
    log.write(f"{os.getpid()}\n")


def b64(data):
    return base64.b64encode(data).decode()


def webauthn(req):
    with open(os.environ["FAKE_HELPER_LOG"] + "-window", "w") as f:
        json.dump(req.get("window"), f)
    cred_id, salts = ("bmV3", req["salts"]) if req["op"] == "enroll" else next(iter(req["creds"].items()))
    outputs = [base64.urlsafe_b64encode(hashlib.sha256((cred_id + s).encode()).digest()).decode().rstrip("=") for s in salts]
    return json.dumps({"cred_id": cred_id, "outputs": outputs}).encode()


def answer(op, args):
    if os.environ.get("FAKE_HELPER_HANG"):
        time.sleep(30)
    mode = os.environ.get("FAKE_HELPER_WEBAUTHN")
    if op.startswith("webauthn"):
        if mode:
            return "err " + mode
        return "ok 9" if op == "webauthn-version" else "ok " + b64(webauthn(json.loads(base64.b64decode(args[0]))))
    if op == "ping":
        return "ok 1"
    if op == "protect-text":
        return "ok " + (b"open:" + base64.b64decode(args[0])).hex()
    if op == "unprotect-text":
        raw = bytes.fromhex(args[0])
        return "ok " + b64(raw[5:]) if raw.startswith(b"open:") else "err The data is invalid."
    tag = hashlib.sha256(base64.b64decode(args[0])).digest()[:8]
    if op == "protect":
        return "ok " + b64(tag + base64.b64decode(args[1]))
    if op == "unprotect":
        blob = base64.b64decode(args[1])
        return "ok " + b64(blob[8:]) if blob[:8] == tag else "err The data is invalid."
    return "err unknown request"


while line := sys.stdin.readline():
    op, *args = line.split()
    print(answer(op, args), flush=True)
'''


@pytest.fixture
def fake_helper(tmp_path, monkeypatch):
    exe = tmp_path / "cred-helper.exe"
    exe.write_text(f"#!{sys.executable}\n{FAKE_HELPER}")
    exe.chmod(0o755)
    log = tmp_path / "launches"
    monkeypatch.setenv("FAKE_HELPER_LOG", str(log))
    monkeypatch.delenv("FAKE_HELPER_HANG", raising=False)
    monkeypatch.delenv("FAKE_HELPER_WEBAUTHN", raising=False)
    return types.SimpleNamespace(exe=str(exe), launches=lambda: len(log.read_text().split()) if log.exists() else 0)


def test_one_process_per_call_by_default(fake_helper):
    h = Helper(fake_helper.exe)
    assert h.unprotect(h.protect(CANARY)) == CANARY
    right, wrong = os.urandom(32), os.urandom(32)
    blob = h.protect_bytes(CANARY.encode(), right)
    assert h.unprotect_bytes(blob, right) == CANARY.encode()
    with pytest.raises(CredError, match="wrong key for this blob"):
        h.unprotect_bytes(blob, wrong)
    assert fake_helper.launches() == 5


def test_keep_alive_serves_every_call_from_one_process(fake_helper):
    h = Helper(fake_helper.exe, keep_alive=True)
    blob = h.protect_bytes(b"data", b"entropy")
    with pytest.raises(CredError, match="wrong key"):
        h.unprotect_bytes(blob, b"other")
    assert h.unprotect_bytes(blob, b"entropy") == b"data"
    assert h.protocol() == "1"
    assert fake_helper.launches() == 1
    proc = h._proc
    h.close()
    assert h._proc is None and proc.returncode == 0


def test_keep_alive_starts_a_new_helper_when_the_old_one_died(fake_helper):
    h = Helper(fake_helper.exe, keep_alive=True)
    assert h.protocol() == "1"
    h._proc.kill()
    h._proc.wait()
    assert h.protocol() == "1"
    assert fake_helper.launches() == 2
    h.close()


@pytest.mark.parametrize("keep_alive", [False, True])
def test_a_helper_that_hangs_times_out(fake_helper, monkeypatch, keep_alive):
    monkeypatch.setenv("FAKE_HELPER_HANG", "1")
    monkeypatch.setattr(dpapi, "TIMEOUT", 0.5)
    h = Helper(fake_helper.exe, keep_alive=keep_alive)
    with pytest.raises(CredError, match="did not answer"):
        h.protocol()
    assert h._proc is None


def test_a_damaged_blob_never_reaches_the_helper(fake_helper):
    h = Helper(fake_helper.exe)
    for blob in ("00\nping", "00\n"):
        with pytest.raises(CredError, match="damaged"):
            h.unprotect(blob)
    for blob in ("AA== ping", "AA==\n"):
        with pytest.raises(CredError, match="damaged"):
            h.unprotect_bytes(blob, b"entropy")
    assert fake_helper.launches() == 0


def test_a_missing_helper_says_how_to_fall_back(tmp_path):
    with pytest.raises(CredError, match="CREDSTORE_HELPER=off"):
        Helper(str(tmp_path / "nowhere.exe")).protocol()


def test_the_store_uses_the_helper_when_it_is_installed(tmp_path, monkeypatch):
    monkeypatch.delenv("CREDSTORE_HELPER", raising=False)
    monkeypatch.setattr(dpapi, "HELPER_PATHS", str(tmp_path / "Users" / "*" / "cred-helper.exe"))
    assert isinstance(Store(tmp_path / "a.db").dpapi, PowerShell)
    installed = tmp_path / "Users" / "me" / "cred-helper.exe"
    installed.parent.mkdir(parents=True)
    installed.touch()
    assert Store(tmp_path / "b.db").dpapi.exe == str(installed)
    monkeypatch.setenv("CREDSTORE_HELPER", "off")
    assert isinstance(Store(tmp_path / "c.db").dpapi, PowerShell)
    monkeypatch.setenv("CREDSTORE_HELPER", "/elsewhere/cred-helper.exe")
    assert Store(tmp_path / "d.db").dpapi.exe == "/elsewhere/cred-helper.exe"


def test_the_agent_keeps_one_helper_for_all_its_reads(env, fake_helper):
    store = Store(env / "store.db", dpapi=Helper(fake_helper.exe), fido=FakeFido(), ask_passphrase=lambda prompt: PASSPHRASE)
    store.keys.init(PASSPHRASE)
    key = bytearray(store.keys.data_key("unlock"))
    before = fake_helper.launches()
    a = agent.Agent(store, key, ttl=60, idle=60, path=env / "unused.sock")
    store.put("prod", a.dispatch("protect", {"name": "prod", "secret": "p4ss"}, os.getpid())["blob"], "locked")
    for _ in range(3):
        assert a.dispatch("get", {"name": "prod"}, os.getpid())["secret"] == "p4ss"
    assert fake_helper.launches() == before + 1
    a.sock = types.SimpleNamespace(close=lambda: None)
    a.close("test")
    assert store.dpapi._proc is None


class Garbled(FakeDPAPI):
    def unprotect(self, blob):
        return "garbled"


def test_doctor_cross_check(fake_helper, tmp_path):
    h = Helper(fake_helper.exe)
    assert helper_matches_powershell(h, h)[0] == "ok"
    assert helper_matches_powershell(h, Garbled()) == ("FAIL", "cred-helper.exe and powershell.exe decrypt to different values")
    assert helper_matches_powershell(h, Helper(str(tmp_path / "nowhere.exe")))[0] == "FAIL"


def fake_prf(cred_id, salt):
    return hashlib.sha256((b64e(cred_id) + b64e(salt)).encode()).digest()


@pytest.fixture
def fake_uv(tmp_path):
    """A uv.exe that answers every request with the same credential, and counts its launches."""
    exe, log = tmp_path / "uv.exe", tmp_path / "uv-launches"
    reply = json.dumps({"cred_id": b64e(b"from-uv"), "outputs": [b64e(b"o" * 32)]})
    exe.write_text(f"#!{sys.executable}\nimport sys\nsys.stdin.read()\nopen({str(log)!r}, 'a').write('x')\nprint({reply!r})\n")
    exe.chmod(0o755)
    return types.SimpleNamespace(exe=str(exe), launches=lambda: len(log.read_text()) if log.exists() else 0)


def test_device_prompts_go_through_the_helper(fake_helper, fake_uv):
    fido = WindowsFido(fake_uv.exe, Helper(fake_helper.exe))
    s1, s2 = b"1" * 32, b"\xff" * 32
    assert fido.enroll("cred.local", [s1, s2]) == (b64d("bmV3"), [fake_prf(b64d("bmV3"), s) for s in (s1, s2)])
    assert fido.prf("cred.local", {b"k1": [s1]}) == (b"k1", [fake_prf(b"k1", s1)])
    assert fido.helper_api() == 9
    assert fake_uv.launches() == 0


def test_the_window_text_goes_to_the_helper_unless_turned_off(fake_helper, tmp_path, monkeypatch):
    monkeypatch.delenv("CREDSTORE_PROMPT_WINDOW", raising=False)
    fido, window = WindowsFido(helper=Helper(fake_helper.exe)), {"title": "cred: read \"é\"", "lines": ["asked by: me"]}

    def shown():
        return json.loads((tmp_path / "launches-window").read_text())

    fido.prf("cred.local", {b"k1": [b"1" * 32]}, window)
    assert shown() == window
    fido.enroll("cred.local", [b"1" * 32], window=window)
    assert shown() == window
    monkeypatch.setenv("CREDSTORE_PROMPT_WINDOW", "off")
    fido.prf("cred.local", {b"k1": [b"1" * 32]}, window)
    assert shown() is None


def test_a_helper_from_before_webauthn_leaves_prompts_to_uv(fake_helper, fake_uv, monkeypatch):
    monkeypatch.setenv("FAKE_HELPER_WEBAUTHN", "unknown request")
    fido = WindowsFido(fake_uv.exe, Helper(fake_helper.exe))
    assert fido.prf("cred.local", {b"k1": [b"1" * 32]}) == (b"from-uv", [b"o" * 32])
    assert fido.helper_api() is None
    assert fake_uv.launches() == 1


def test_a_prompt_that_failed_in_the_helper_is_not_asked_again_through_uv(fake_helper, fake_uv, monkeypatch):
    monkeypatch.setenv("FAKE_HELPER_WEBAUTHN", "NotAllowedError: The operation was canceled by the user. (0x800704C7)")
    with pytest.raises(CredError, match="^WebAuthn: NotAllowedError: The operation was canceled"):
        WindowsFido(fake_uv.exe, Helper(fake_helper.exe)).prf("cred.local", {b"k1": [b"1" * 32]})
    assert fake_uv.launches() == 0


def test_helper_off_means_uv_for_device_prompts(fake_helper, fake_uv, monkeypatch):
    monkeypatch.setenv("CREDSTORE_HELPER", fake_helper.exe)
    assert WindowsFido(fake_uv.exe).prf("cred.local", {b"k1": [b"1" * 32]})[0] == b"k1"
    monkeypatch.setenv("CREDSTORE_HELPER", "off")
    assert WindowsFido(fake_uv.exe).prf("cred.local", {b"k1": [b"1" * 32]})[0] == b"from-uv"


def test_doctor_says_what_opens_device_prompts(env, fake_helper, fake_uv, monkeypatch, capsys):
    monkeypatch.setenv("CREDSTORE_UV_EXE", fake_uv.exe)
    store = Store(env / "store.db", dpapi=FakeDPAPI(), fido=WindowsFido(helper=Helper(fake_helper.exe)), ask_passphrase=lambda prompt: PASSPHRASE)
    main(["doctor", "--device"], store)
    assert "[ ok ] device prompts: cred-helper.exe (webauthn.dll API 9)" in capsys.readouterr().out
    monkeypatch.setenv("FAKE_HELPER_WEBAUTHN", "unknown request")
    main(["doctor", "--device"], store)
    assert f"[ ok ] device prompts: {fake_uv.exe} (helper/install.sh" in capsys.readouterr().out
    monkeypatch.setenv("FAKE_HELPER_WEBAUTHN", "webauthn.dll is not available")
    main(["doctor", "--device"], store)
    assert "[FAIL] WebAuthn: webauthn.dll is not available" in capsys.readouterr().out
