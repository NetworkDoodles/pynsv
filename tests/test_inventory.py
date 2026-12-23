import pytest

from netplumb.inventory import InventoryError, load_testbed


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
    monkeypatch.delenv("NETPLUMB_USERNAME", raising=False)
    monkeypatch.delenv("NETPLUMB_PASSWORD", raising=False)
    with pytest.raises(InventoryError, match="NETPLUMB_USERNAME and NETPLUMB_PASSWORD"):
        device.credentials()
    monkeypatch.setenv("NETPLUMB_USERNAME", "lab")
    monkeypatch.setenv("NETPLUMB_PASSWORD", "lab-only")
    assert device.credentials() == ("lab", "lab-only")
