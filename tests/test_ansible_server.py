"""The role that installs the server: all of it except what needs root and systemd. That part is
in .github/workflows/server.yml."""
from __future__ import annotations

import filecmp
import json
import os
import sys

import pytest
import yaml

pytest.importorskip("ansible")
pytest.importorskip("starlette")
pytest.importorskip("joserfc")
pytest.importorskip("cryptography")

from pynsv.gui import settings  # noqa: E402
from pynsv.vault import Vault  # noqa: E402
from test_ansible import COLLECTION, ROOT, tool  # noqa: E402
from test_serve import certificate  # noqa: E402
from test_signon import idp  # noqa: E402, F401

ROLE = COLLECTION / "roles" / "server"
FILES = ("install.sh", "pynsv-admin", "pynsv.service", "pynsv.logrotate", "server.yaml")


@pytest.mark.parametrize("name", FILES)
def test_it_has_the_same_files_as_the_install_by_hand(name):
    assert filecmp.cmp(ROOT / "server" / name, ROLE / "files" / name, shallow=False)


def test_its_options_are_all_described():
    told = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())
    told = told["argument_specs"]["main"]["options"]
    usual = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    needed = {name for name, one in told.items() if one.get("required")}
    assert needed | usual.keys() == told.keys() and not needed & usual.keys()
    assert {name for name, one in told.items() if one.get("no_log")} == {
        "pynsv_server_password", "pynsv_server_client_secret", "pynsv_server_logins"}


def test_the_version_it_installs_is_this_one():
    usual = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    import tomllib
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert usual["pynsv_server_version"] == version.partition(".dev")[0]


@pytest.fixture
def role(tmp_path, idp, monkeypatch):  # noqa: F811
    monkeypatch.delenv("PYNSV_OIDC_CLIENT_SECRET")
    etc, lib = tmp_path / "etc", tmp_path / "lib"
    etc.mkdir()
    (lib / "network").mkdir(parents=True)
    certificate(tmp_path)
    (tmp_path / "devices.yaml").write_text(
        "devices:\n  leaf1: {host: 192.0.2.11, platform: eos}\n")
    (tmp_path / "admin").write_text(
        f"#!/bin/sh\numask 077\nPYNSV_VAULT={lib}/vault.json PYNSV_VAULT_KEY_FILE={etc}/vault.key "
        f'exec {sys.executable} -m pynsv.cli "$@"\n')
    (tmp_path / "admin").chmod(0o755)
    given = {
        "pynsv_server_etc": str(etc), "pynsv_server_lib": str(lib),
        "pynsv_server_log": str(tmp_path), "pynsv_server_setup": str(ROLE / "files"),
        "pynsv_server_as": ["env"], "pynsv_server_admin": [str(tmp_path / "admin")],
        "pynsv_server_address": "https://pynsv.corp.test", "pynsv_server_issuer": idp.issuer,
        "pynsv_server_certificate": str(tmp_path / "tls.pem"),
        "pynsv_server_certificate_key": str(tmp_path / "tls.key"),
        "pynsv_server_client_secret": "cl1ent", "pynsv_server_username": "reader",
        "pynsv_server_password": "-d3vice \"'$x", "pynsv_server_operators": ["net-ops"],
        "pynsv_server_testbed": str(tmp_path / "devices.yaml"),
        "pynsv_server_logins": {"NETBOX_TOKEN": "t0ken"},
        "pynsv_server_settings": {"workers": 4},
        "pynsv_server_sign_on": {"groups_claim": "roles"}}
    (tmp_path / "play.yml").write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "roles": ["networkdoodles.pynsv.server"]}]))

    def run(**more):
        (tmp_path / "vars.json").write_text(json.dumps({**given, **more}))
        return tool("ansible-playbook", "-v", "-i", "localhost,", "-e",
                    f"@{tmp_path / 'vars.json'}", "-e",
                    f"ansible_python_interpreter={sys.executable}",
                    "--skip-tags", "install,service", str(tmp_path / "play.yml"),
                    ANSIBLE_PIPELINING="1")      # several times faster on a Mac
    run.etc, run.lib = etc, lib
    return run


@pytest.mark.skipif(os.name != "posix", reason="a role for Linux")
def test_the_role(role):
    done = role(pynsv_server_start=False)
    assert done.returncode == 0, done.stdout + done.stderr
    found = settings.load(role.etc / "server.yaml")
    assert (found.address, found.port, found.workers) == ("https://pynsv.corp.test", 443, 4)
    assert found.sign_on.operators == ["net-ops"] and found.sign_on.groups_claim == "roles"
    for name in ("tls.pem", "tls.key"):
        assert (role.etc / name).read_bytes() == (role.etc.parent / name).read_bytes()
    vault = Vault(role.lib / "vault.json", role.etc / "vault.key")
    assert vault.get("PYNSV_OIDC_CLIENT_SECRET") == "cl1ent"
    assert vault.get("PYNSV_PASSWORD") == "-d3vice \"'$x" and vault.get("NETBOX_TOKEN") == "t0ken"
    assert "leaf1" in (role.lib / "network" / "testbed.yaml").read_text()
    for one in (*role.etc.iterdir(), role.lib / "vault.json"):
        assert one.stat().st_mode & 0o077 == 0, one
    for secret in ("cl1ent", "d3vice", "t0ken", "PRIVATE KEY"):
        assert secret not in done.stdout + done.stderr

    again = role(pynsv_server_start=False)
    assert again.returncode == 0 and "changed=0 " in again.stdout, again.stdout

    other = role(pynsv_server_start=False, pynsv_server_password="new")
    assert "changed=1 " in other.stdout and vault.get("PYNSV_PASSWORD") == "new"


@pytest.mark.skipif(os.name != "posix", reason="a role for Linux")
@pytest.mark.parametrize("wrong, said", [
    ({"pynsv_server_operators": []}, "Name the groups that get in"),
    ({"pynsv_server_address": "http://pynsv.corp.test"}, "has to start with https://"),
])
def test_what_the_role_refuses(role, wrong, said):
    done = role(pynsv_server_start=False, **wrong)
    assert done.returncode and said in done.stdout + done.stderr, done.stdout
