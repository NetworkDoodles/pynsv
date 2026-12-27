import pytest

from pynsv.inventory import Device
from pynsv.transport import TransportError
from pynsv.transport import ssh as ssh_module
from pynsv.transport.ssh import SshTransport, _why, ssh_command


def device(**fields):
    return Device(**{"name": "r1", "host": "192.0.2.1", "platform": "iosxe"} | fields)


@pytest.mark.parametrize(("setting", "asked"), [
    (True, "StrictHostKeyChecking=accept-new"),     # the default
    ("strict", "StrictHostKeyChecking=yes"),
    (False, "StrictHostKeyChecking=no"),
])
def test_what_the_host_key_setting_asks_of_ssh(setting, asked):
    command = ssh_command(device(check_host_key=setting), "ci")
    assert [part for part in command if part.startswith("StrictHostKey")] == [asked]
    # Only a device whose key is not checked at all is kept out of the known hosts.
    assert ("UserKnownHostsFile=/dev/null" in command) is (setting is False)


def test_a_host_key_is_checked_unless_the_testbed_says_otherwise():
    assert device().check_host_key is True


def test_the_host_is_never_taken_for_an_option():
    command = ssh_command(device(host="-oProxyCommand=true", port=2222), "ci")
    assert command[-2:] == ["--", "-oProxyCommand=true"]
    assert command[1:5] == ["-p", "2222", "-l", "ci"]


def test_old_key_types_are_allowed_only_where_asked_for():
    assert "HostKeyAlgorithms=+ssh-rsa" not in ssh_command(device(), "ci")
    assert "HostKeyAlgorithms=+ssh-rsa" in ssh_command(device(legacy_ssh=True), "ci")


@pytest.mark.parametrize(("fields", "username"), [({}, "ci -oX=y"), ({"host": "a b"}, "ci")])
def test_a_space_can_not_add_an_argument(fields, username):
    with pytest.raises(TransportError, match="with a space in it"):
        ssh_command(device(**fields), username)


@pytest.mark.parametrize(("fields", "said", "told"), [
    ({}, "open failed, error: 'host key verification failed'", "ssh-keygen -R '192.0.2.1'"),
    ({"port": 2222}, "error: 'host key verification failed'", "ssh-keygen -R '[192.0.2.1]:2222'"),
    ({"check_host_key": "strict"}, "'host key verification failed'", "isn't in known_hosts"),
    ({}, "password prompt seen multiple times, assuming authentication failed",
     "refused the username or password"),
    ({}, "error: 'could not resolve hostname'", "no host named 192.0.2.1"),
    ({}, "error: 'no matching key exchange method found'", "legacy_ssh: true"),
    ({}, "operation failed: session.Session authenticate: open failed", "nothing answered"),
    ({}, "InputOutput: ", "nothing answered"),
    ({}, "something new", "something new"),
])
def test_a_failed_login_says_what_to_do(fields, said, told):
    assert told in _why(device(**fields), RuntimeError(said))


def test_a_missing_ssh_program_is_named(monkeypatch):
    pytest.importorskip("scrapli")
    monkeypatch.setattr(ssh_module.shutil, "which", lambda name: None)
    monkeypatch.setenv("PYNSV_USERNAME", "ci")
    monkeypatch.setenv("PYNSV_PASSWORD", "ci")
    with pytest.raises(TransportError, match="openssh-client"):
        SshTransport(device()).open()
