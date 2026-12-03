"""The cred-helper.exe backend, against a stand-in that speaks the same line protocol."""

import os
import sys
import types

import pytest

from credstore import agent, dpapi
from credstore.cli import CANARY, helper_matches_powershell
from credstore.core import CredError
from credstore.dpapi import Helper, PowerShell
from credstore.store import Store
from tests.conftest import PASSPHRASE, FakeDPAPI, FakeFido

FAKE_HELPER = r'''
import base64, hashlib, os, sys, time

with open(os.environ["FAKE_HELPER_LOG"], "a") as log:
    log.write(f"{os.getpid()}\n")


def b64(data):
    return base64.b64encode(data).decode()


def answer(op, args):
    if os.environ.get("FAKE_HELPER_HANG"):
        time.sleep(30)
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
