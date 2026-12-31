"""The Ansible collection, by running playbooks with it."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

pytest.importorskip("ansible")

ROOT = Path(__file__).parent.parent
COLLECTION = ROOT / "ansible_collections" / "networkdoodles" / "pynsv"
EXAMPLE = ROOT / "examples" / "prepost"
HOSTS = {"leaf1": {"ansible_host": "192.0.2.11", "ansible_network_os": "arista.eos.eos"},
         "r1": {"ansible_host": "192.0.2.41", "ansible_network_os": "cisco.ios.ios"}}
BEFORE = str(EXAMPLE / "recordings" / "before")
AFTER = str(EXAMPLE / "recordings" / "after")


def tool(name, *args, **env):
    return subprocess.run(
        [str(Path(sys.executable).parent / name), *args], capture_output=True, text=True,
        env={**os.environ, "ANSIBLE_COLLECTIONS_PATH": str(ROOT), "ANSIBLE_NOCOLOR": "1",
             "ANSIBLE_STDOUT_CALLBACK": "default", **env})


@pytest.fixture
def play(tmp_path):
    """Run tasks. Each is (module, its options); the result of the last one comes back."""
    def run(*tasks, hosts=HOSTS, on="all", extra=(), **env):
        written = []
        for number, (module, options) in enumerate(tasks):
            written.append({f"networkdoodles.pynsv.{module}": options, "register": f"r{number}",
                            "ignore_errors": True})
        last = f"r{len(tasks) - 1}"
        written.append({"ansible.builtin.debug": {
            "msg": "RESULT {{ inventory_hostname }} {{ " + last + " | to_json | b64encode }}."},
            "vars": {"ansible_connection": "local"}})
        (tmp_path / "play.yml").write_text(yaml.safe_dump([{
            "hosts": on, "gather_facts": False, "tasks": written}]))
        (tmp_path / "hosts.yml").write_text(yaml.safe_dump({"all": {"hosts": hosts}}))
        done = tool("ansible-playbook", "-i", str(tmp_path / "hosts.yml"),
                    str(tmp_path / "play.yml"), *extra, **env)
        found = {name: json.loads(base64.b64decode(said)) for name, said in
                 re.findall(r"RESULT (\S+) ([\w+/=]+)\.", done.stdout)}
        assert found, done.stdout + done.stderr
        return found
    return run


def one(found):
    return next(iter(found.values()))


def test_a_change(play, tmp_path):
    options = {"baseline": "before.json", "checks": [str(EXAMPLE / "checks.yaml")]}
    before = ("snapshot", {"dest": "before.json", "replay": BEFORE})
    same = one(play(before, ("check", {**options, "replay": BEFORE})))
    assert not same["failed"]
    assert same["msg"] == "Every check passed. Nothing changed"
    found = one(play(before, ("check", {**options, "replay": AFTER, "save": "new/after.json",
                                        "reports": ["change.html"]})))
    assert found["failed"]
    assert not found["changed"]
    assert len(found["changes"]) == 5
    assert {row["device"] for row in found["failed_checks"]} == {"leaf1"}
    assert "state is idle, not established" in found["msg"]
    assert (tmp_path / "change.html").is_file()
    assert (tmp_path / "new" / "after.json").is_file()
    saved = one(play(("check", {**options, "snapshot": "new/after.json"})))
    assert len(saved["changes"]) == 5


def test_a_failed_check_stops_the_play(tmp_path):
    (tmp_path / "play.yml").write_text(yaml.safe_dump([{
        "hosts": "all", "gather_facts": False, "tasks": [
            {"networkdoodles.pynsv.check": {"baseline": str(EXAMPLE / "baseline.json"),
                                            "replay": AFTER}},
            {"ansible.builtin.debug": {"msg": "went on"}}]}]))
    (tmp_path / "hosts.yml").write_text(yaml.safe_dump({"all": {"hosts": HOSTS}}))
    done = tool("ansible-playbook", "-i", str(tmp_path / "hosts.yml"), str(tmp_path / "play.yml"))
    assert done.returncode
    assert "went on" not in done.stdout


def test_the_example(tmp_path):
    folder = shutil.copytree(ROOT / "examples", tmp_path / "examples") / "ansible"
    for after, outcome in ((BEFORE, 0), (AFTER, 2)):
        done = tool("ansible-playbook", "-i", str(folder / "inventory.yml"),
                    str(folder / "change.yml"), "-e", f"before={BEFORE}", "-e", f"after={after}")
        assert done.returncode == outcome, done.stdout
    assert (folder / "change.html").is_file()


def test_from_localhost(play, tmp_path):
    hosts = {**HOSTS, "localhost": {"ansible_connection": "local"}}
    found = play(("snapshot", {"dest": "all.json", "replay": BEFORE, "hosts": ["leaf1", "r1"]}),
                 hosts=hosts, on="localhost")
    assert found["localhost"]["changed"]
    assert set(json.loads((tmp_path / "all.json").read_text())["devices"]) == {"leaf1", "r1"}


def test_state_of_each_host(play):
    found = play(("state", {"features": ["bgp"], "replay": AFTER}))
    assert set(found) == {"leaf1", "r1"}
    rows = found["leaf1"]["state"]["bgp"].values()
    assert "idle" in {row["state"] for row in rows}
    assert not found["leaf1"]["changed"]


def test_check_mode_writes_nothing(play, tmp_path):
    play(("snapshot", {"dest": "before.json", "replay": BEFORE}),
         ("check", {"baseline": str(EXAMPLE / "baseline.json"), "replay": AFTER,
                    "reports": ["change.html"]}))
    (tmp_path / "before.json").unlink()
    (tmp_path / "change.html").unlink()
    done = tool("ansible-playbook", "--check", "-i", str(tmp_path / "hosts.yml"),
                str(tmp_path / "play.yml"))
    assert "failed=0" in done.stdout or "ignored=1" in done.stdout
    assert not (tmp_path / "before.json").exists()
    assert not (tmp_path / "change.html").exists()


def test_logins_go_in_the_environment_only(play, tmp_path):
    """A stand-in for pynsv writes down what it is given."""
    fake = tmp_path / "fake"
    fake.write_text(f"""#!{sys.executable}
import json, os, sys
file = sys.argv[sys.argv.index("--testbed") + 1]
json.dump({{"argv": sys.argv, "testbed": open(file).read(), "env": dict(os.environ)}},
          open({str(tmp_path / "given.json")!r}, "w"))
""")
    fake.chmod(0o755)
    hosts = {
        "a": {"ansible_network_os": "junos"},
        "b": {**HOSTS["r1"], "ansible_user": "ann", "ansible_password": "s3cret-a",
              "ansible_port": 2222, "ansible_connection": "ansible.netcommon.network_cli",
              "pynsv_legacy_ssh": True, "pynsv_jump": "bastion.example.net"},
        "c": {**HOSTS["leaf1"], "ansible_user": "{{ 'bo' + 'b' }}", "ansible_ssh_pass": "s3cret-b",
              "ansible_port": 443, "ansible_connection": "ansible.netcommon.httpapi",
              "pynsv_check_host_key": "strict"}}
    found = one(play(("snapshot", {"dest": "x.json", "executable": str(fake)}), hosts=hosts))
    given = json.loads((tmp_path / "given.json").read_text())
    devices = json.loads(given["testbed"])["devices"]
    assert devices["b"]["port"] == 2222
    assert devices["b"]["legacy_ssh"] is True
    assert devices["b"]["jump"] == "bastion.example.net"
    assert "port" not in devices["c"]
    assert devices["c"]["check_host_key"] == "strict"
    assert devices["a"] == {"host": "a", "platform": "junos"}
    assert given["env"][devices["b"]["password_env"]] == "s3cret-a"
    assert given["env"][devices["c"]["username_env"]] == "bob"
    assert given["env"][devices["c"]["password_env"]] == "s3cret-b"
    assert "s3cret" not in given["testbed"] + str(given["argv"]) + str(found)


@pytest.mark.parametrize(("module", "options", "hosts", "words"), [
    ("snapshot", {"dest": "x.json"}, {"a": {}}, "Set ansible_network_os or pynsv_platform"),
    ("snapshot", {"dest": "x.json", "executable": "no-such-pynsv"}, HOSTS, "pip install"),
    ("snapshot", {"dest": "x.json", "hosts": ["nobody"]}, HOSTS, "not in the inventory: nobody"),
    ("snapshot", {}, HOSTS, "dest"),
    ("check", {}, HOSTS, "baseline"),
    ("check", {"baseline": "missing.json"}, HOSTS, "missing.json"),
    ("state", {"features": ["weather"], "replay": BEFORE}, HOSTS, "weather")])
def test_mistakes_are_explained(play, module, options, hosts, words):
    found = one(play((module, options), hosts=hosts))
    assert found["failed"]
    assert words in found["msg"]


def test_a_host_that_is_left_out_is_not_called_unchanged(play):
    found = one(play(("check", {"baseline": str(EXAMPLE / "baseline.json"), "replay": BEFORE}),
                     extra=("--limit", "r1")))
    assert found["failed"]
    assert found["not_compared"]


def test_documentation_matches_the_options():
    for name in ("snapshot", "check", "state"):
        done = tool("ansible-doc", "-j", "-t", "module", f"networkdoodles.pynsv.{name}")
        assert done.returncode == 0, done.stderr
        doc = json.loads(done.stdout)[f"networkdoodles.pynsv.{name}"]["doc"]
        code = (COLLECTION / "plugins" / "action" / f"{name}.py").read_text()
        own = set(re.findall(r'"(\w+)": \{"type"', code))
        shared = {"known_hosts", "workers", "replay", "executable"} - (
            {"workers"} if name == "state" else set())
        assert set(doc["options"]) == own | shared


def test_the_collection_can_be_built(tmp_path):
    done = tool("ansible-galaxy", "collection", "build", str(COLLECTION), "--output-path",
                str(tmp_path))
    assert done.returncode == 0, done.stderr
    assert list(tmp_path.glob("networkdoodles-pynsv-*.tar.gz"))


def test_versions_go_together():
    # The docs say what people can install, so between releases all of it names the last one.
    released = re.search(r"^## ([\d.]+) - ", (ROOT / "CHANGELOG.md").read_text(), re.M)
    project = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M)
    assert released and project
    assert project[1] == released[1] or ".dev" in project[1]
    galaxy = yaml.safe_load((COLLECTION / "galaxy.yml").read_text())
    assert galaxy["version"] == released[1]
    assert f"pynsv,v{released[1]}" in (ROOT / "docs" / "ansible.md").read_text()
    assert (COLLECTION / "requirements.txt").read_text() == f"pynsv[ssh]>={released[1]}\n"
