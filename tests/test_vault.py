"""The vault: what is in it, who can read it, and that every login is looked up there too."""
import base64
import io
import json
import logging
import os
import shutil
import stat
import subprocess
import sys

import pytest

from pynsv import logins, vault
from pynsv._source import Source, SourceError, basic
from pynsv.cli import main
from pynsv.inventory import Device, InventoryError, JumpHost
from pynsv.redact import Redactor
from pynsv.servicenow import login
from pynsv.vault import Vault, VaultError

pytest.importorskip("cryptography")
SECRET = "correct horse é"
posix = pytest.mark.skipif(os.name != "posix", reason="Windows has other permissions")


@pytest.fixture
def made(tmp_path, monkeypatch):
    for name in list(os.environ):
        if name.startswith(("PYNSV_", "SERVICENOW_")):
            monkeypatch.delenv(name)
    for name in ("data", "keys"):
        (tmp_path / name).mkdir()
    one = Vault.create(tmp_path / "data" / "vault.json", tmp_path / "keys" / "vault.key")
    monkeypatch.setenv("PYNSV_VAULT", str(one.path))
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(one.key_file))
    return one


def test_what_goes_in_comes_out_and_shows_nowhere(made):
    made.set({"PYNSV_USERNAME": "netops", "PYNSV_PASSWORD": SECRET})
    made.set({"CORE_PASSWORD": "other"})
    assert made.names() == ["CORE_PASSWORD", "PYNSV_PASSWORD", "PYNSV_USERNAME"]
    assert made.get("PYNSV_PASSWORD") == SECRET and made.get("NOT_THERE") is None
    raw = made.path.read_text("utf-8")
    for hidden in ("netops", "correct", "horse", "CORE", "USERNAME"):       # the names neither
        assert hidden not in raw and base64.b64encode(hidden.encode()).decode()[:6] not in raw
    made.remove(["CORE_PASSWORD"])
    assert made.get("CORE_PASSWORD") is None
    assert os.listdir(made.path.parent) == ["vault.json"]       # nothing half-written is left


def test_the_same_login_never_looks_the_same(made):
    seen = set()
    for _ in range(20):
        made.set({"PYNSV_PASSWORD": SECRET})
        outer = json.loads(made.path.read_text("utf-8"))
        seen |= {outer["nonce"], outer["data"]}
    assert len(seen) == 40


def test_any_change_without_the_key_is_noticed(made):
    made.set({"PYNSV_PASSWORD": SECRET})
    outer = json.loads(made.path.read_text("utf-8"))
    for part in ("nonce", "data"):
        whole = base64.b64decode(outer[part])
        for at in range(len(whole)):
            changed = whole[:at] + bytes([whole[at] ^ 1]) + whole[at + 1:]
            made.path.write_text(json.dumps(
                outer | {part: base64.b64encode(changed).decode()}), "utf-8")
            with pytest.raises(VaultError, match="somebody changed the file"):
                made.get("PYNSV_PASSWORD")


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"pynsv_vault": 1}', "not json", "null",
                                  '{"pynsv_vault": 1, "nonce": "", "data": ""}',
                                  '{"pynsv_vault": 1, "nonce": "!", "data": 5}'])
def test_a_file_that_is_no_vault(made, text):
    made.path.write_text(text, "utf-8")
    with pytest.raises(VaultError):
        made.names()


def test_a_newer_vault_says_so(made):
    outer = json.loads(made.path.read_text("utf-8")) | {"pynsv_vault": 2}
    made.path.write_text(json.dumps(outer), "utf-8")
    with pytest.raises(VaultError, match="newer pyNSV"):
        made.names()


def test_the_vault_is_no_use_without_its_own_key(made, tmp_path):
    made.set({"PYNSV_PASSWORD": SECRET})
    (tmp_path / "else").mkdir()
    other = Vault.create(tmp_path / "else" / "vault.json", tmp_path / "keys" / "other.key")
    with pytest.raises(VaultError, match="another vault") as raised:
        Vault(made.path, other.key_file).names()
    assert raised.value.__cause__ is None and SECRET not in str(raised.value)
    for text in ("", "short", "?" * 44, base64.b64encode(b"x" * 31).decode()):
        other.key_file.write_text(text, "utf-8")
        with pytest.raises(VaultError, match="isn't the key of a vault"):
            other.names()
    other.key_file.unlink()
    with pytest.raises(VaultError, match="can't read the key"):
        other.names()


@posix
def test_only_its_owner_can_read_what_is_made(made):
    old = os.umask(0)
    try:
        made.rekey(made.key_file.with_name("next.key"))
    finally:
        os.umask(old)
    for path in (made.path, made.key_file):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    made.key_file.chmod(0o644)
    with pytest.raises(VaultError, match="chmod 600"):
        made.names()
    made.key_file.chmod(0o440)      # how a service manager hands one over
    assert made.names() == []


@posix
def test_a_change_leaves_the_owner_the_rights_and_the_link(made, monkeypatch, tmp_path):
    made.path.chmod(0o640)
    link = tmp_path / "link.json"
    link.symlink_to(made.path)
    taken = []
    monkeypatch.setattr(os, "chown", lambda path, *who: taken.append(who))
    real = os.stat
    monkeypatch.setattr(vault.os, "stat", lambda path, **more: os.stat_result(
        [*real(path, **more)[:4], 12345, *real(path, **more)[5:]])
        if ".pynsv-vault-" in str(path) else real(path, **more))
    Vault(link, made.key_file).set({"A": "b"})
    assert link.is_symlink() and made.get("A") == "b"
    assert taken == [(os.getuid(), made.path.stat().st_gid)]
    assert stat.S_IMODE(made.path.stat().st_mode) == 0o640


def test_nothing_is_overwritten(made, tmp_path):
    before = made.path.read_bytes(), made.key_file.read_bytes()
    with pytest.raises(VaultError, match="already"):
        Vault.create(made.path, tmp_path / "keys" / "new.key")
    with pytest.raises(VaultError, match="already"):
        Vault.create(tmp_path / "data" / "new.json", made.key_file)
    with pytest.raises(VaultError, match="already"):
        made.rekey(made.key_file)
    assert (made.path.read_bytes(), made.key_file.read_bytes()) == before
    assert os.listdir(tmp_path / "keys") == ["vault.key"]


def test_the_key_goes_somewhere_else(made, tmp_path):
    for make in (lambda: Vault.create(tmp_path / "v", tmp_path / "data" / ".." / "k"),
                 lambda: made.rekey(made.path.parent / "k")):
        with pytest.raises(VaultError, match="another folder"):
            make()


def test_two_changes_at_the_same_time(made, monkeypatch):
    late = Vault(made.path, made.key_file)
    read = late._read

    def slow():
        found = read()
        made.set({"FIRST": "1"})
        return found
    monkeypatch.setattr(late, "_read", slow)
    with pytest.raises(VaultError, match="changed at the same time"):
        late.set({"SECOND": "2"})
    assert made.names() == ["FIRST"] and os.listdir(made.path.parent) == ["vault.json"]


def test_a_new_key(made):
    made.set({"PYNSV_PASSWORD": SECRET})
    old_file, old_vault = made.key_file, made.path.read_bytes()
    made.rekey(made.key_file.with_name("next.key"))
    assert made.get("PYNSV_PASSWORD") == SECRET
    with pytest.raises(VaultError, match="doesn't open"):
        Vault(made.path, old_file).names()
    made.path.write_bytes(old_vault)        # a backup from before
    assert Vault(made.path, old_file).get("PYNSV_PASSWORD") == SECRET


def test_a_new_key_that_can_not_be_used_changes_nothing(made, monkeypatch):
    before = made.path.read_bytes()

    def full(*_):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(vault.os, "replace", full)
    with pytest.raises(VaultError, match="No space left"):
        made.rekey(made.key_file.with_name("next.key"))
    assert made.path.read_bytes() == before and made.names() == []
    assert os.listdir(made.key_file.parent) == ["vault.key"]


# Where logins are looked up

def test_the_environment_comes_first(made, monkeypatch):
    made.set({"PYNSV_USERNAME": "vaulted", "PYNSV_PASSWORD": SECRET})
    sw1 = Device(name="sw1", host="192.0.2.1", platform="eos")
    assert sw1.credentials() == ("vaulted", SECRET) and sw1.enable_password() == SECRET
    monkeypatch.setenv("PYNSV_USERNAME", "typed")
    monkeypatch.setenv("PYNSV_PASSWORD", "")        # as good as not set
    made.set({"PYNSV_ENABLE": "more"})
    assert sw1.credentials() == ("typed", SECRET) and sw1.enable_password() == "more"
    made.remove(["PYNSV_PASSWORD"])
    with pytest.raises(InventoryError, match="set PYNSV_PASSWORD to log in"):
        sw1.credentials()


def test_without_a_vault_nothing_needs_its_package(monkeypatch):
    monkeypatch.delenv("PYNSV_VAULT", raising=False)
    monkeypatch.delenv("PYNSV_VAULT_KEY_FILE", raising=False)
    monkeypatch.setitem(sys.modules, "pynsv.vault", None)       # importing it would fail
    assert logins.get("NOT_THERE") is None


def test_the_missing_package_is_named(made, monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)

    def none(key):
        raise ModuleNotFoundError(name="cryptography")
    monkeypatch.setattr("builtins.__import__", lambda name, *rest, real=__import__: (
        none(name) if name.startswith("cryptography") else real(name, *rest)))
    with pytest.raises(VaultError, match=r"pynsv\[vault\]"):
        made.names()


def test_integrations_look_there_too(made, monkeypatch):
    source = Source(url="https://example.service-now.com")
    made.set({"SERVICENOW_USERNAME": "api", "SERVICENOW_PASSWORD": "pw"})
    assert basic("servicenow", source) == {
        "Authorization": "Basic " + base64.b64encode(b"api:pw").decode()}
    made.set({"SERVICENOW_TOKEN": "an-api-key"})
    assert login(source) == {"x-sn-apikey": "an-api-key"}
    monkeypatch.delenv("PYNSV_VAULT_KEY_FILE")
    with pytest.raises(SourceError, match="set PYNSV_VAULT_KEY_FILE"):
        login(source)


def test_what_is_in_the_vault_is_hidden_from_messages(made):
    made.set({"PYNSV_PASSWORD": SECRET})
    assert Redactor()(f"login {SECRET} failed") == "login <redacted> failed"


def test_a_vault_that_can_not_be_read_is_no_missing_login(made, example, tmp_path, capsys):
    made.path.write_text("{}", "utf-8")
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text("devices:\n  sw1: {host: 192.0.2.1, platform: eos}\n", "utf-8")
    assert main(["learn", "--testbed", str(testbed), "-o", str(tmp_path / "s.json")]) == 2
    said = capsys.readouterr().err
    assert "isn't a vault, or it is damaged" in said and "Traceback" not in said


@posix
@pytest.mark.skipif(not shutil.which("ssh"), reason="needs ssh")
def test_the_password_of_a_jump_host_goes_into_no_file(made, monkeypatch):
    from pynsv.transport._jump import JumpSetup
    jump = JumpHost(host="hop.example.net")
    made.set({"PYNSV_JUMP_USERNAME": "hop", "PYNSV_JUMP_PASSWORD": SECRET})
    setup = JumpSetup(Device(name="sw1", host="192.0.2.1", platform="eos", jump=jump), jump, [])
    try:
        askpass = setup._folder / "askpass"
        assert all(SECRET not in path.read_text("utf-8") for path in setup._folder.iterdir())
        said = subprocess.run([askpass, "hop@hop.example.net's password: "], capture_output=True)
        assert said.stdout.decode() == SECRET + "\n"
        other = subprocess.run([askpass, "One-time code: "], capture_output=True)
        assert other.stdout == b"" and other.returncode == 1
    finally:
        setup.close()


# The commands

def answers(monkeypatch, *given):
    left = list(given)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda _: left.pop(0))
    monkeypatch.setattr(vault.getpass, "getpass", lambda _: left.pop(0))
    return left


def test_the_commands(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("PYNSV_USERNAME", raising=False)
    monkeypatch.delenv("PYNSV_PASSWORD", raising=False)
    for name in ("data", "keys"):
        (tmp_path / name).mkdir()
    file, key = tmp_path / "data" / "v.json", tmp_path / "keys" / "v.key"
    assert main(["vault", "create", str(file), str(key)]) == 0
    said = capsys.readouterr().out
    assert f"PYNSV_VAULT={file.resolve()}" in said and "keep a copy" in said
    assert key.read_text("utf-8").strip() not in said
    monkeypatch.setenv("PYNSV_VAULT", str(file))
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(key))
    left = answers(monkeypatch, "netops", SECRET, SECRET)
    assert main(["vault", "set"]) == 0 and not left
    monkeypatch.setattr(sys, "stdin", io.StringIO("other\n"))
    assert main(["vault", "set", "CORE_PASSWORD", "--stdin"]) == 0
    monkeypatch.setenv("CORE_PASSWORD", "x")
    capsys.readouterr()
    assert main(["vault", "list"]) == 0
    assert capsys.readouterr().out == (
        "CORE_PASSWORD  (not used: the environment has one too)\nPYNSV_PASSWORD\nPYNSV_USERNAME\n")
    held = Vault(file, key)
    assert held.get("PYNSV_PASSWORD") == SECRET and held.get("CORE_PASSWORD") == "other"
    assert main(["vault", "rekey", str(tmp_path / "keys" / "2.key")]) == 0
    said = capsys.readouterr().out
    assert "2.key" in said and "change the passwords" in said
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(tmp_path / "keys" / "2.key"))
    assert main(["vault", "remove", "CORE_PASSWORD"]) == 0
    assert main(["vault", "remove", "CORE_PASSWORD"]) == 2
    assert "not in the vault: CORE_PASSWORD" in capsys.readouterr().err


@pytest.mark.parametrize(("words", "given", "said"), [
    (["set", "p@ss word"], [], "name the variable"),
    (["set", "PYNSV_VAULT_KEY_FILE"], [], "can't be in it"),
    (["set", "A_PASSWORD"], ["one", "two"], "weren't the same"),
    (["set", "A_PASSWORD"], ["", ""], "can't be empty"),
    (["set", "A_PASSWORD"], ["a\tb", "a\tb"], "control character"),
    (["set", "--stdin"], [], "for one variable"),
])
def test_what_is_refused(made, monkeypatch, capsys, words, given, said):
    answers(monkeypatch, *given)
    assert main(["vault", *words]) == 2
    err = capsys.readouterr().err
    assert said in err and made.names() == []
    assert "p@ss" not in err        # somebody typed the password where the name goes


def test_nobody_to_ask(made, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert main(["vault", "set"]) == 2
    assert "--stdin" in capsys.readouterr().err


def test_no_vault_to_work_on(monkeypatch, capsys):
    monkeypatch.delenv("PYNSV_VAULT", raising=False)
    monkeypatch.delenv("PYNSV_VAULT_KEY_FILE", raising=False)
    assert main(["vault", "list"]) == 2
    assert "set PYNSV_VAULT and PYNSV_VAULT_KEY_FILE" in capsys.readouterr().err


def test_nothing_is_logged(made, caplog):
    with caplog.at_level(logging.DEBUG):
        made.set({"PYNSV_PASSWORD": SECRET})
        made.get("PYNSV_PASSWORD")
    assert SECRET not in caplog.text
