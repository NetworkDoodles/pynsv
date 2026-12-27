import pytest

from pynsv.inventory import InventoryError, load_testbed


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
