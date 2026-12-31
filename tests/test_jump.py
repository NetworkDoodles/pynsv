"""Logins through a jump host, and logins with Netmiko, against SSH servers on this computer."""
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

from pynsv.inventory import Device, InventoryError, load_testbed
from pynsv.pyats_testbed import load_pyats_testbed
from pynsv.redact import Redactor
from pynsv.transport import CommandNotSupported, TransportError
from pynsv.transport import ssh as ssh_module
from pynsv.transport._jump import explain
from pynsv.transport.netmiko import NetmikoTransport
from pynsv.transport.ssh import SshTransport, ssh_transport
from pynsv.vault import Vault

paramiko = pytest.importorskip("paramiko")
pytest.importorskip("netmiko")

from ssh_server import Server  # noqa: E402

needs_ssh = pytest.mark.skipif(sys.platform == "win32" or not shutil.which("ssh"),
                               reason="needs Scrapli and ssh")
BOTH = [pytest.param(SshTransport, id="ssh", marks=needs_ssh),
    pytest.param(NetmikoTransport, id="netmiko")]


@pytest.fixture
def servers(monkeypatch, tmp_path_factory):
    if sys.platform != "win32":
        pytest.importorskip("scrapli")
    for name, value in {"PYNSV_USERNAME": "ci", "PYNSV_PASSWORD": "device-pw",
                        "PYNSV_JUMP_USERNAME": "hop", "PYNSV_JUMP_PASSWORD": "jump-pw"}.items():
        monkeypatch.setenv(name, value)
    # Nobody's own keys take part
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path_factory.mktemp("home")))
    device, jump = Server("device"), Server("jump")
    yield device, jump
    device.close()
    jump.close()


def known(file, *hosts):
    """A file with the key of each host, given as (server, key)."""
    file.write_text("".join(f"[127.0.0.1]:{server.port} {key.get_name()} {key.get_base64()}\n"
                            for server, key in hosts), encoding="utf-8")


def through(device, jump, **fields):
    hop = {"host": "127.0.0.1", "port": jump.port} | fields.pop("hop", {}) if jump else None
    return Device(**{"name": "sw1", "host": "127.0.0.1", "port": device.port, "platform": "eos",
                     "jump": hop} | fields)


@pytest.mark.parametrize("way", BOTH)
def test_a_device_behind_a_jump_host(servers, tmp_path, monkeypatch, way):
    device, jump = servers
    (tmp_path / "temp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "temp"))
    login = way(through(device, jump), str(tmp_path / "keys"), True)
    login.open()
    try:
        assert login.send("show whoami").strip() == "I am sw1"
        with pytest.raises(CommandNotSupported, match="Invalid input"):
            login.send("show nothing")
        with pytest.raises(TransportError, match="rejected 'show clock x': % Ambiguous"):
            login.send("show clock x")
    finally:
        login.close()
    assert jump.asked_for == [("127.0.0.1", device.port)]
    # Each password went to its own host, and only there.
    assert set(jump.tried) == {("hop", "jump-pw")}
    assert set(device.tried) == {("ci", "device-pw")}
    # The keys of both are remembered, and nothing is left behind.
    keys = paramiko.HostKeys(str(tmp_path / "keys"))        # some systems scramble the names
    assert all(keys.check(f"[127.0.0.1]:{one.port}", one.key) for one in servers)
    assert os.listdir(tmp_path / "temp") == []


@pytest.mark.parametrize("way", BOTH)
def test_both_logins_from_the_vault(servers, tmp_path, monkeypatch, way):
    device, jump = servers
    for name in ("data", "keys"):
        (tmp_path / name).mkdir()
    vault = Vault.create(tmp_path / "data" / "vault.json", tmp_path / "keys" / "vault.key")
    names = ("PYNSV_USERNAME", "PYNSV_PASSWORD", "PYNSV_JUMP_USERNAME", "PYNSV_JUMP_PASSWORD")
    vault.set({name: os.environ[name] for name in names})
    for name in names:
        monkeypatch.delenv(name)
    monkeypatch.setenv("PYNSV_VAULT", str(vault.path))
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(vault.key_file))
    login = way(through(device, jump), str(tmp_path / "known"), True)
    login.open()
    try:
        assert login.send("show whoami").strip() == "I am sw1"
    finally:
        login.close()
    assert set(jump.tried) == {("hop", "jump-pw")} and set(device.tried) == {("ci", "device-pw")}


@pytest.mark.parametrize("way", BOTH)
def test_the_jump_host_never_gets_the_password_of_the_device(servers, tmp_path, monkeypatch, way):
    device, jump = servers
    monkeypatch.delenv("PYNSV_JUMP_PASSWORD")
    with pytest.raises(TransportError, match="jump host 127.0.0.1 port .* refused the login"):
        way(through(device, jump), str(tmp_path / "keys"), True).open()
    assert jump.tried == [] and device.tried == []


@pytest.mark.parametrize("way", BOTH)
def test_a_wrong_password_for_the_jump_host(servers, tmp_path, monkeypatch, way):
    device, jump = servers
    monkeypatch.setenv("PYNSV_JUMP_PASSWORD", "it's $wrong")
    with pytest.raises(TransportError, match="refused the login.*PYNSV_JUMP_PASSWORD"):
        way(through(device, jump), str(tmp_path / "keys"), True).open()
    assert jump.tried == [("hop", "it's $wrong")]


@pytest.mark.parametrize("way", BOTH)
def test_a_wrong_password_for_the_device_is_not_blamed_on_the_jump_host(
        servers, tmp_path, monkeypatch, way):
    device, jump = servers
    monkeypatch.setenv("PYNSV_PASSWORD", "wrong")
    with pytest.raises(TransportError) as failed:
        way(through(device, jump), str(tmp_path / "keys"), True).open()
    # ssh may be gone before Scrapli has read why, so its words aren't always there.
    assert f"127.0.0.1 port {device.port}" in str(failed.value)
    assert way is SshTransport or "refused the username or password" in str(failed.value)
    assert "jump" not in str(failed.value)


@pytest.mark.parametrize("way", BOTH)
def test_a_device_the_jump_host_can_not_reach(servers, tmp_path, way):
    device, jump = servers
    device.close()
    with pytest.raises(TransportError, match="let pyNSV in, but can't reach 127.0.0.1 port"):
        way(through(device, jump), str(tmp_path / "keys"), True).open()


@pytest.mark.parametrize("way", BOTH)
@pytest.mark.parametrize("which", ["device", "jump"])
def test_a_host_key_that_changed_stops_the_login(servers, tmp_path, way, which):
    device, jump = servers
    keys = tmp_path / "keys"
    other = paramiko.ECDSAKey.generate()
    known(keys, (device, other if which == "device" else device.key),
          (jump, other if which == "jump" else jump.key))
    with pytest.raises(TransportError, match="key of .*has changed.*ssh-keygen -R") as failed:
        way(through(device, jump), str(keys), True).open()
    assert ("jump host" in str(failed.value)) is (which == "jump")
    assert device.tried == []       # no password for a host that isn't the one it was


@pytest.mark.parametrize("way", BOTH)
@pytest.mark.parametrize("which", ["device", "jump"])
def test_a_host_key_nobody_has_seen(servers, tmp_path, way, which):
    device, jump = servers
    keys = tmp_path / "keys"
    seen = {"device": jump, "jump": device}[which]
    known(keys, (seen, seen.key))
    with pytest.raises(TransportError, match="isn't (in|among)") as failed:
        way(through(device, jump), str(keys), False).open()
    assert ("jump host" in str(failed.value)) is (which == "jump")
    assert device.tried == []


@pytest.mark.parametrize("way", BOTH)
def test_a_device_whose_key_is_not_checked_says_nothing_about_the_jump_host(way):
    device = Device(name="a", host="192.0.2.1", platform="eos", check_host_key=False,
                    jump="192.0.2.9")
    assert device.jump and device.jump.check_host_key is True


def test_netmiko_without_a_jump_host_keeps_to_the_testbed(servers, tmp_path, monkeypatch):
    device, _ = servers
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    mine = tmp_path / ".ssh" / "known_hosts"
    any_key = NetmikoTransport(through(device, None, check_host_key=False))
    any_key.open()
    any_key.close()
    assert not mine.exists()
    with pytest.raises(TransportError, match="isn't in known_hosts"):
        NetmikoTransport(through(device, None, check_host_key="strict")).open()
    mine.parent.mkdir()
    mine.write_bytes(b"# mine")       # no line end: the new key still gets a line of its own
    for _ in range(2):
        login = NetmikoTransport(through(device, None))
        login.open()
        login.close()
    lines = mine.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# mine" and len(lines) == 2


def test_each_computer_gets_the_login_that_works_there(monkeypatch):
    device = Device(name="a", host="192.0.2.1", platform="eos")
    monkeypatch.setattr(ssh_module.sys, "platform", "linux")
    assert isinstance(ssh_transport(device), SshTransport)
    monkeypatch.setattr(ssh_module.sys, "platform", "win32")
    assert isinstance(ssh_transport(device), NetmikoTransport)


def test_netmiko_only_sends_show_commands():
    with pytest.raises(TransportError, match="only show commands"):
        NetmikoTransport(Device(name="a", host="192.0.2.1", platform="eos")).send("reload")


def test_one_jump_host_for_the_whole_testbed(tmp_path):
    file = tmp_path / "testbed.yaml"
    file.write_text("""\
jump: bastion.example.net
devices:
  a: {host: 192.0.2.1, platform: eos}
  b: {host: 192.0.2.2, platform: eos, jump: false}
  c: {host: 192.0.2.3, platform: eos, jump: {host: other.example.net, port: 2222}}
""", encoding="utf-8")
    found = load_testbed(file).devices
    assert found["a"].jump and found["a"].jump.host == "bastion.example.net"
    assert found["b"].jump is None
    assert found["c"].jump and (found["c"].jump.host, found["c"].jump.port) == (
        "other.example.net", 2222)


def test_a_jump_host_in_a_csv_file(tmp_path):
    file = tmp_path / "testbed.csv"
    file.write_text("name,host,platform,jump\na,192.0.2.1,eos,bastion.example.net\n"
                    "b,192.0.2.2,eos,\n", encoding="utf-8")
    found = load_testbed(file).devices
    assert found["a"].jump and found["a"].jump.host == "bastion.example.net"
    assert found["b"].jump is None


@pytest.mark.parametrize(("jump", "told"), [
    ("ann@bastion.example.net", "leave the user name out"),
    ("two words", "one name or address"),
    ("{host: b, password_env: 'not a name'}", "name of an environment variable"),
    ("{host: b, password: secret}", "Extra inputs"),
])
def test_a_jump_host_that_can_not_be_right(tmp_path, jump, told):
    file = tmp_path / "testbed.yaml"
    file.write_text(f"jump: {jump}\ndevices:\n  a: {{host: 192.0.2.1, platform: eos}}\n",
                    encoding="utf-8")
    with pytest.raises(InventoryError, match=told):
        load_testbed(file)


def test_a_pyats_testbed_with_a_proxy_says_which_setting_to_use(tmp_path):
    file = tmp_path / "pyats.yaml"
    file.write_text("""\
devices:
  a: &a
    os: eos
    connections: {cli: {protocol: ssh, ip: 192.0.2.1, proxy: bastion}}
  b:
    <<: *a
    custom: {pynsv: {jump: bastion.example.net}}
""", encoding="utf-8")
    found = load_pyats_testbed(file)
    assert "custom.pynsv.jump" in found.skipped["a"]
    jump = found.testbed.devices["b"].jump
    assert jump and jump.host == "bastion.example.net"


def test_the_login_to_a_jump_host_is_kept_out_of_what_is_said(tmp_path):
    file = tmp_path / "testbed.yaml"
    file.write_text("jump: {host: b, password_env: HOP_PW}\n"
                    "devices:\n  a: {host: 192.0.2.1, platform: eos}\n", encoding="utf-8")
    redact = Redactor({"HOP_PW": "open-sesame"})
    redact.watch(load_testbed(file))
    assert "open-sesame" not in redact("it said open-sesame")


@pytest.mark.parametrize(("said", "told"), [
    ("ssh: connect to host b port 22: Operation timed out", "can't reach the jump host b port 22"),
    ("ssh: Could not resolve hostname b: nodename nor servname", "no host named b (the jump"),
    ("channel 0: open failed: administratively prohibited: open failed", "let pyNSV in, but"),
    ("Welcome to b", None),
])
def test_what_the_jump_host_said(said, told):
    device = Device(name="a", host="192.0.2.1", platform="eos", jump="b")
    assert device.jump
    found = explain(device, device.jump, said)
    assert found is None if told is None else told in str(found)


@needs_ssh
def test_a_file_name_with_odd_characters_reaches_the_jump_host_whole(servers, tmp_path):
    device, jump = servers
    keys = tmp_path / "50%h$HOME"
    login = SshTransport(through(device, jump), str(keys), True)
    login.open()
    login.close()
    assert len(keys.read_text(encoding="utf-8").splitlines()) == 2
    assert os.listdir(tmp_path) == [keys.name]
