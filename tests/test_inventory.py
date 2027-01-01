import pytest

from pynsv._source import Row, pick
from pynsv.inventory import Device, InventoryError, JumpHost, load_testbed


def test_yaml(example):
    testbed = load_testbed(example / "testbed.yaml")
    assert [(d.name, d.platform, d.port) for d in testbed.devices.values()] == [
        ("leaf1", "eos", 22), ("r1", "iosxe", 22)]


def test_csv(tmp_path):
    path = tmp_path / "devices.csv"
    path.write_text("name,host,platform,port\nr1,192.0.2.41,iosxe,\nsw1,192.0.2.51,nxos,2222\n")
    testbed = load_testbed(path)
    assert testbed.devices["r1"].port == 22
    assert testbed.devices["sw1"].port == 2222


def test_unknown_platform_is_refused(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text("devices:\n  fw1:\n    host: 192.0.2.1\n    platform: panos\n")
    with pytest.raises(InventoryError, match="unknown platform 'panos'"):
        load_testbed(path)


def test_a_password_in_the_file_is_refused(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text("devices:\n  r1:\n    host: 192.0.2.1\n    platform: iosxe\n    password: x\n")
    with pytest.raises(InventoryError):
        load_testbed(path)


def test_missing_file():
    with pytest.raises(InventoryError, match="not found"):
        load_testbed("no-such-file.yaml")


def test_credentials_come_from_the_environment(example_testbed, monkeypatch):
    device = example_testbed.devices["r1"]
    monkeypatch.delenv("PYNSV_USERNAME", raising=False)
    monkeypatch.delenv("PYNSV_PASSWORD", raising=False)
    with pytest.raises(InventoryError, match="PYNSV_USERNAME and PYNSV_PASSWORD"):
        device.credentials()
    monkeypatch.setenv("PYNSV_USERNAME", "lab")
    monkeypatch.setenv("PYNSV_PASSWORD", "lab-only")
    assert device.credentials() == ("lab", "lab-only")


def test_legacy_ssh_is_off_unless_asked_for(tmp_path):
    path = tmp_path / "tb.yaml"
    path.write_text(
        "devices:\n"
        "  new: {host: 192.0.2.1, platform: iosxe}\n"
        "  old: {host: 192.0.2.2, platform: iosxe, legacy_ssh: true}\n"
    )
    devices = load_testbed(path).devices
    assert devices["new"].legacy_ssh is False
    assert devices["old"].legacy_ssh is True
    assert devices["new"].check_host_key is True


@pytest.mark.parametrize(("name", "text"), [
    ("tb.yaml", "devices:\n"
                "  a: {host: 192.0.2.1, platform: eos, check_host_key: strict}\n"
                "  b: {host: 192.0.2.2, platform: eos, check_host_key: false}\n"
                "  c: {host: 192.0.2.3, platform: eos}\n"),
    ("tb.csv", "name,host,platform,check_host_key\n"
               "a,192.0.2.1,eos,strict\nb,192.0.2.2,eos,false\nc,192.0.2.3,eos,\n"),
])
def test_check_host_key_from_a_file(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    assert [d.check_host_key for d in load_testbed(path).devices.values()] == [
        "strict", False, True]


def test_a_mistyped_check_host_key_is_refused(tmp_path):
    path = tmp_path / "tb.yaml"
    path.write_text("devices:\n  a: {host: 192.0.2.1, platform: eos, check_host_key: stirct}\n")
    with pytest.raises(InventoryError, match="check_host_key"):
        load_testbed(path)


@pytest.mark.parametrize("host", [
    "fe80::1%';touch${IFS}x;'", "$(id)", "a;id", "a`id`", "-oProxyCommand=id", "a b", "a'b", "a%h",
    "a\n", "ann@192.0.2.1", ""])
def test_a_host_is_a_name_or_an_address(host):
    for kind in (lambda: Device(name="a", host=host, platform="eos"), lambda: JumpHost(host=host)):
        with pytest.raises(ValueError):
            kind()


@pytest.mark.parametrize("host", ["192.0.2.1", "2001:db8::1", "::1", "fe80::1%eth0.10", "core_sw-1",
                                  "core1.example.net", "fe80::1%Ethernet1-2"])
def test_what_a_host_can_be(host):
    assert Device(name="a", host=host, platform="eos", jump=host).host == host


@pytest.mark.parametrize("text", [
    "devices:\n  r1: {host: 192.0.2.1, platform: eos, password: hunter2}\n",
    "devices:\n  r1: {host: 192.0.2.1, platform: eos, port: hunter2}\n",
    "devices:\n  r1:\n    password: hunter2: x\n",
    "netbox: {url: 'https://a.example', token: hunter2}\n"])
def test_what_is_wrong_is_said_without_quoting_the_file(tmp_path, text):
    path = tmp_path / "testbed.yaml"
    path.write_text(text)
    with pytest.raises(InventoryError) as wrong:
        load_testbed(path)
    assert "hunter2" not in str(wrong.value)


def test_an_address_from_a_source_has_nothing_behind_it():
    """Python takes anything after the % of an IPv6 address."""
    found, out = pick([Row("a", "a", "fe80::1%';id;'", ("EOS",), ()),
                       Row("b", "b", "2001:db8::1", ("EOS",), ())], {"EOS": "eos"}, "")
    assert found == {"b": {"host": "2001:db8::1", "platform": "eos"}}
    assert out == {"a": "it has no address"}
