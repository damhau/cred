import os

import pytest

from credstore import audit
from credstore.core import CredError, b64d
from credstore.keys import passphrase_slot_keys, secret_entropy, short_command, window_text
from tests.conftest import PASSPHRASE


def test_init_creates_a_yubikey_and_a_passphrase_slot(keyed):
    assert [s["method"] for s in keyed.keyslots()] == ["fido2", "passphrase"]
    assert keyed.default_tier() == "locked"


def test_init_twice_is_refused(keyed):
    with pytest.raises(CredError, match="already exist"):
        keyed.keys.init(PASSPHRASE)


def test_short_passphrase_is_refused(store):
    with pytest.raises(CredError, match="at least"):
        store.keys.init("short")
    assert store.keyslots() == []


def test_yubikey_and_passphrase_open_the_same_keys(keyed):
    by_key = keyed.keys.data_keys("fido2")
    by_passphrase = keyed.keys.data_keys("passphrase")
    assert by_key == by_passphrase
    assert len(by_key["unlock"]) == 32 and by_key["unlock"] != by_key["confirm"]


def test_wrong_passphrase(keyed):
    keyed.ask_passphrase = lambda prompt: "not the passphrase"
    with pytest.raises(CredError, match="wrong passphrase"):
        keyed.keys.data_key("unlock", "passphrase")


def test_unplugged_yubikey(keyed):
    keyed.fido.plugged = False
    with pytest.raises(CredError, match="timed out"):
        keyed.keys.data_key("unlock")
    assert len(keyed.keys.data_key("unlock", "passphrase")) == 32


def test_unlock_output_cannot_open_the_confirm_key(keyed):
    """The agent only ever sees the PRF output for the unlock salt; it must not open the confirm key."""
    slot = keyed.keyslots()[0]
    cred_id = b64d(slot["params"]["cred_id"])
    _, (unlock_output,) = keyed.fido.prf("cred.local", {cred_id: [b64d(slot["params"]["salt_unlock"])]})
    assert keyed.dpapi.unprotect_bytes(slot["wrapped_unlock"], unlock_output)
    with pytest.raises(CredError):
        keyed.dpapi.unprotect_bytes(slot["wrapped_confirm"], unlock_output)


def test_backup_yubikey(keyed):
    first = b64d(keyed.keyslots()[0]["params"]["cred_id"])
    keyed.keys.add_device("yubikey", "backup")
    second = b64d(keyed.keyslots()[-1]["params"]["cred_id"])
    keyed.fido.plugged = second
    assert keyed.keys.data_keys() == keyed.keys.data_keys("passphrase")
    keyed.fido.plugged = first
    assert keyed.keys.data_key("confirm") == keyed.keys.data_key("confirm", "passphrase")


def test_change_passphrase(keyed):
    before = keyed.keys.data_keys()
    keyed.keys.set_passphrase(lambda: "a brand new recovery phrase", "fido2")
    assert [s["method"] for s in keyed.keyslots()].count("passphrase") == 1
    keyed.ask_passphrase = lambda prompt: "a brand new recovery phrase"
    assert keyed.keys.data_keys("passphrase") == before
    keyed.ask_passphrase = lambda prompt: PASSPHRASE
    with pytest.raises(CredError, match="wrong passphrase"):
        keyed.keys.data_keys("passphrase")


def test_slot_removal_guards(keyed):
    fido, passphrase = keyed.keyslots()
    with pytest.raises(CredError, match="only recovery passphrase"):
        keyed.keys.remove(passphrase["id"])
    keyed.keys.remove(fido["id"])
    with pytest.raises(CredError, match="last key slot"):
        keyed.keys.remove(passphrase["id"], force=True)
    assert keyed.keys.data_key("unlock")


def test_secret_entropy_binds_the_name():
    key = b"k" * 32
    assert secret_entropy(key, "a") != secret_entropy(key, "b")
    assert secret_entropy(key, "a") != secret_entropy(b"j" * 32, "a")


def test_passphrase_slot_keys_depend_on_salt():
    params = {"salt": "AAAAAAAAAAAAAAAAAAAAAA", "n": 2**10, "r": 8, "p": 1}
    other = {**params, "salt": "AQEBAQEBAQEBAQEBAQEBAQ"}
    assert passphrase_slot_keys("pw", params) == passphrase_slot_keys("pw", params)
    assert passphrase_slot_keys("pw", params)["unlock"] != passphrase_slot_keys("pw", other)["unlock"]


def test_init_with_windows_hello(store):
    store.keys.init(PASSPHRASE, device="hello")
    hello, _ = store.keyslots()
    assert [s["method"] for s in store.keyslots()] == ["hello", "passphrase"]
    assert b64d(hello["params"]["cred_id"]) in store.fido.platform
    assert store.keys.default_method() == "hello"
    assert store.keys.data_keys() == store.keys.data_keys("passphrase")


def test_init_with_the_passphrase_only(store):
    store.keys.init(PASSPHRASE, device=None)
    assert [s["method"] for s in store.keyslots()] == ["passphrase"]
    assert store.keys.default_method() == "passphrase"
    assert store.fido.touches == 0
    assert len(store.keys.data_key("unlock")) == 32


def test_windows_hello_without_prf_says_which_update_it_needs(store):
    store.fido.hello_prf = False
    with pytest.raises(CredError, match="no PRF output .*February 2026.*Settings > Accounts > Passkeys"):
        store.keys.init(PASSPHRASE, device="hello")
    assert store.keyslots() == []


def test_windows_hello_with_prf_only_on_an_assertion(store):
    store.fido.hello_prf_at_create = False
    store.keys.init(PASSPHRASE, device="hello")
    assert store.fido.touches == 2
    assert store.keys.data_keys() == store.keys.data_keys("passphrase")


def test_the_device_chosen_at_init_stays_the_default(keyed):
    keyed.keys.add_device("hello")
    yubikey, hello = (b64d(s["params"]["cred_id"]) for s in keyed.keyslots() if s["method"] != "passphrase")
    assert keyed.keys.default_method() == "fido2"
    keyed.keys.data_keys()
    assert keyed.fido.asked[-1] == {yubikey}
    by_hello = keyed.keys.data_keys("hello")
    assert keyed.fido.asked[-1] == {hello}
    assert by_hello == keyed.keys.data_keys("passphrase")


def test_a_device_that_is_not_enrolled(keyed):
    with pytest.raises(CredError, match="no Windows Hello enrolled.*cred key add hello"):
        keyed.keys.data_key("unlock", "hello")


def test_the_prompt_is_logged_before_the_device_is_asked(keyed, monkeypatch):
    keyed.set("root", "r00t", tier="confirm")
    at_prompt, prf = [], keyed.fido.prf
    monkeypatch.setattr(keyed.fido, "prf", lambda *args: at_prompt.append(audit.entries()[-1]) or prf(*args))
    keyed.get("root")
    (entry,) = at_prompt
    assert {k: entry[k] for k in ("event", "device", "action", "name", "tier")} == {
        "event": "prompt", "device": "yubikey", "action": "read", "name": "root", "tier": "confirm"}
    assert entry["chain"][0].startswith(f"{os.getpid()} ")


def test_every_prompt_gets_an_answer_entry(keyed):
    keyed.keys.add_device("hello")
    keyed.keys.set_passphrase(lambda: "a brand new recovery phrase")
    keyed.keys.data_key("unlock")
    entries = [(e["event"], e["device"], e["action"]) for e in audit.entries()]
    asked = [("yubikey", "enroll"), ("yubikey", "key-add"), ("hello", "enroll"), ("yubikey", "key-passwd"), ("yubikey", "open-unlock")]
    assert entries == [(event, *a) for a in asked for event in ("prompt", "answer")]


@pytest.mark.parametrize("failure, error", [(CredError("WebAuthn: timed out"), "WebAuthn: timed out"), (KeyboardInterrupt(), "KeyboardInterrupt")])
def test_a_prompt_that_fails_is_logged_with_its_error(keyed, monkeypatch, failure, error):
    def prf(*args):
        raise failure
    monkeypatch.setattr(keyed.fido, "prf", prf)
    with pytest.raises(type(failure)):
        keyed.keys.data_key("unlock", reason={"action": "unlock"})
    answer = audit.entries()[-1]
    assert (answer["event"], answer["action"], answer["ok"], answer["error"]) == ("answer", "unlock", False, error)


def test_the_passphrase_raises_no_device_prompt(keyed):
    before = len(audit.entries())
    keyed.keys.data_key("unlock", "passphrase")
    assert len(audit.entries()) == before


def test_a_prompt_that_cannot_be_logged_is_refused(keyed, env):
    log = env / "audit.log"
    log.unlink()
    log.mkdir()
    touches = keyed.fido.touches
    with pytest.raises(CredError, match="audit log"):
        keyed.keys.data_key("unlock")
    assert keyed.fido.touches == touches


@pytest.mark.parametrize("entry, shown", [
    ("12 /home/me/.local/share/uv/tools/credstore/bin/python3 /home/me/.local/bin/cred get ebics/pass", "cred get ebics/pass"),
    ("12 /home/me/ebics/.venv/bin/python3.11 /home/me/ebics/.venv/bin/ebics statements", "ebics statements"),
    ("12 python3 -c print(1)", "python3 -c print(1)"),
    ("12 -bash", "-bash"),
    ("12 /usr/bin/find /", "find /"),
    ("12 evil\u202e\x1b[2J", "evil??[2J"),
    ("12 ", ""),
])
def test_short_command(entry, shown):
    assert short_command(entry) == shown


def test_window_text():
    chain = ["4 /usr/bin/python3 /home/me/.local/bin/cred get root", "3 uv run app", "2 -bash", "1 /init"]
    assert window_text({"action": "read", "name": "root", "chain": chain}) == {
        "title": 'cred: read "root"', "lines": ["asked by: cred get root", "started by: uv run app", "started by: -bash"]}
    assert window_text({"action": "unlock", "chain": []}) == {"title": "cred: unlock the locked secrets", "lines": []}
    assert len(window_text({"action": "unlock", "chain": ["1 " + "x" * 500]})["lines"][0]) < 140


def test_the_device_is_asked_with_the_text_for_the_window(keyed):
    keyed.set("root", "r00t", tier="confirm")
    keyed.get("root")
    assert [w["title"] for w in keyed.fido.windows] == ["cred: enroll this device", 'cred: write "root"', 'cred: read "root"']
