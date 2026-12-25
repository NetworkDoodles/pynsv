from pathlib import Path

import pytest

from pynsv.inventory import InventoryError
from pynsv.pyats_testbed import load_pyats_testbed, looks_like_pyats

# The shape most pyATS testbeds have: one login for the lab, an SSH connection per device.
LAB = """\
testbed:
  name: lab
  credentials:
    default:
      username: "%ENV{LAB_USERNAME}"
      password: "%ENV{LAB_PASSWORD}"
    enable:
      password: "%ENV{LAB_ENABLE}"
devices:
  r1:
    alias: core
    os: iosxe
    type: router
    connections:
      defaults:
        class: unicon.Unicon
      ssh:
        protocol: ssh
        ip: 192.0.2.41
        port: 2222
        ssh_options: "-o StrictHostKeyChecking=no"
  leaf1:
    os: eos
    type: switch
    connections:
      cli:
        protocol: ssh
        host: leaf1.example.net
"""


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "testbed.yaml"
    path.write_text(text)
    return path


def device(tmp_path: Path, body: str, shared: str = ""):
    """Load a testbed with one device, ``r1``, whose entry is ``body``."""
    indented = "".join(f"    {line}\n" for line in body.strip().splitlines())
    return load_pyats_testbed(write(tmp_path, f"{shared}devices:\n  r1:\n{indented}"))


def test_reads_the_os_the_address_and_where_the_login_is(tmp_path):
    found = load_pyats_testbed(write(tmp_path, LAB))
    assert found.skipped == {}
    r1, leaf1 = found.testbed.devices["r1"], found.testbed.devices["leaf1"]
    assert (r1.platform, r1.host, r1.port) == ("iosxe", "192.0.2.41", 2222)
    assert (leaf1.platform, leaf1.host, leaf1.port) == ("eos", "leaf1.example.net", 22)
    assert (r1.username_env, r1.password_env) == ("LAB_USERNAME", "LAB_PASSWORD")


def test_host_key_checking_stays_on_whatever_the_ssh_options_say(tmp_path):
    assert load_pyats_testbed(write(tmp_path, LAB)).testbed.devices["r1"].check_host_key is True


def test_the_nearest_credentials_win(tmp_path):
    shared = ('testbed:\n  credentials:\n    default:\n'
              '      username: "%ENV{LAB_USERNAME}"\n      password: "%ENV{LAB_PASSWORD}"\n')
    found = device(tmp_path, """
os: nxos
credentials:
  default:
    password: "%ENV{NX_PASSWORD}"
connections:
  ssh:
    protocol: ssh
    ip: 192.0.2.5
    credentials:
      default:
        username: "%ENV{NX_SSH_USERNAME}"
""", shared)
    r1 = found.testbed.devices["r1"]
    assert (r1.username_env, r1.password_env) == ("NX_SSH_USERNAME", "NX_PASSWORD")


def test_no_credentials_in_the_file_means_the_usual_variables(tmp_path):
    r1 = device(tmp_path, "os: junos\nconnections:\n  ssh: {protocol: ssh, ip: 192.0.2.7}"
                ).testbed.devices["r1"]
    assert (r1.username_env, r1.password_env) == ("PYNSV_USERNAME", "PYNSV_PASSWORD")


def test_the_default_connection_is_the_one_used(tmp_path):
    found = device(tmp_path, """
os: iosxe
connections:
  defaults: {via: mgmt}
  console: {protocol: ssh, ip: 192.0.2.250, port: 7001}
  mgmt: {protocol: ssh, ip: 192.0.2.41}
""")
    assert found.testbed.devices["r1"].host == "192.0.2.41"


def test_without_a_default_the_first_ssh_connection_is_used(tmp_path):
    found = device(tmp_path, """
os: iosxe
connections:
  console: {protocol: telnet, ip: 192.0.2.250, port: 7001}
  vty: {protocol: ssh, ip: 192.0.2.41}
""")
    assert found.testbed.devices["r1"].host == "192.0.2.41"


@pytest.mark.parametrize("body, why", [
    ("os: linux\nconnections:\n  ssh: {protocol: ssh, ip: 192.0.2.9}", "its os is 'linux'"),
    ("connections:\n  ssh: {protocol: ssh, ip: 192.0.2.9}", "its os is 'not set'"),
    ("os: iosxe", "it has no connections"),
    ("os: iosxe\nconnections:\n  a: {protocol: telnet, ip: 192.0.2.9}", "none of its"),
    ("os: iosxe\nconnections:\n  defaults: {via: a}\n  a: {protocol: telnet, ip: 192.0.2.9}\n"
     "  b: {protocol: ssh, ip: 192.0.2.9}", "'a' isn't SSH"),
    ("os: iosxe\nconnections:\n  defaults: {via: gone}\n  b: {protocol: ssh, ip: 192.0.2.9}",
     "'gone' isn't defined"),
    ("os: iosxe\nconnections:\n  ssh: {protocol: ssh}", "no plain ip or host"),
    ("os: iosxe\nconnections:\n  ssh: {protocol: ssh, ip: '%ENV{R1_ADDRESS}'}",
     "no plain ip or host"),
    ("os: iosxe\nconnections:\n  ssh: {protocol: ssh, ip: 192.0.2.9, port: ssh}", "port"),
    ("os: iosxe\ncustom:\n  pynsv: {colour: blue}\nconnections:\n"
     "  ssh: {protocol: ssh, ip: 192.0.2.9}", "custom.pynsv takes only"),
])
def test_a_device_it_cannot_use_is_left_out_with_the_reason(tmp_path, body, why):
    found = device(tmp_path, body)
    assert found.testbed.devices == {}
    assert why in found.skipped["r1"]


@pytest.mark.parametrize("login", [
    'username: netops\n      password: "%ENV{LAB_PASSWORD}"',
    'username: "%ENV{LAB_USERNAME}"\n      password: hunter2-in-the-file',
    'username: "%ENV{LAB_USERNAME}"\n      password: "%ENC{gAAAAABhunter2-in-the-file}"',
    'username: "%ENV{LAB_USERNAME}"\n      password: "%ASK{}"',
    'username: "%ENV{LAB_USERNAME}"\n      password: "prefix-%ENV{LAB_PASSWORD}"',
])
def test_a_login_written_in_the_file_is_never_read(tmp_path, login):
    found = device(tmp_path, f"""
os: iosxe
credentials:
  default:
      {login}
connections:
  ssh: {{protocol: ssh, ip: 192.0.2.41}}
""")
    assert found.testbed.devices == {}
    assert "only takes a login from the environment" in found.skipped["r1"]
    assert "hunter2" not in found.skipped["r1"] and "netops" not in found.skipped["r1"]


def test_settings_pyats_has_no_field_for_go_under_custom(tmp_path):
    r1 = device(tmp_path, """
os: ios
custom:
  pynsv: {platform: iosxe, check_host_key: false, legacy_ssh: true}
connections:
  ssh: {protocol: ssh, ip: 192.0.2.41}
""").testbed.devices["r1"]
    assert (r1.platform, r1.check_host_key, r1.legacy_ssh) == ("iosxe", False, True)


def test_one_bad_device_does_not_cost_the_others(tmp_path):
    found = load_pyats_testbed(write(tmp_path, LAB + "  jump:\n    os: linux\n"))
    assert sorted(found.testbed.devices) == ["leaf1", "r1"]
    assert list(found.skipped) == ["jump"]


def test_a_file_that_extends_another_is_refused(tmp_path):
    with pytest.raises(InventoryError, match="extends another file"):
        load_pyats_testbed(write(tmp_path, "extends: base.yaml\n" + LAB))


def test_a_missing_or_empty_file_is_an_inventory_error(tmp_path):
    with pytest.raises(InventoryError, match="not found"):
        load_pyats_testbed(tmp_path / "nope.yaml")
    with pytest.raises(InventoryError, match="no 'devices' block"):
        load_pyats_testbed(write(tmp_path, "testbed:\n  name: lab\n"))


def test_broken_yaml_is_reported_by_position_not_by_content(tmp_path):
    broken = LAB.replace('password: "%ENV{LAB_PASSWORD}"', "password: hunter2: oops", 1)
    with pytest.raises(InventoryError) as raised:
        load_pyats_testbed(write(tmp_path, broken))
    assert "not valid YAML at line 6" in str(raised.value)
    assert "hunter2" not in str(raised.value)


def test_telling_the_two_formats_apart(tmp_path, example):
    import yaml
    assert looks_like_pyats(yaml.safe_load(LAB))
    assert looks_like_pyats({"devices": {"r1": {"os": "iosxe"}}})
    assert not looks_like_pyats(yaml.safe_load((example / "testbed.yaml").read_text()))
    assert not looks_like_pyats({"devices": ["r1"]}) and not looks_like_pyats(None)
