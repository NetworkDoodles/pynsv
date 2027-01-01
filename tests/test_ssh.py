import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from pynsv.inventory import Device
from pynsv.transport import TransportError
from pynsv.transport import ssh as ssh_module
from pynsv.transport.ssh import SshTransport, _Turns, _why, ssh_command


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


@pytest.mark.parametrize(("setting", "add_keys", "asked"), [
    # A check takes only the keys in the file, also for a device the testbed is lax about.
    (True, False, "yes"), ("strict", False, "yes"), (False, False, "yes"),
    # learn adds a key that isn't there yet, except where the testbed says not to.
    (True, True, "accept-new"), ("strict", True, "yes"), (False, True, "accept-new"),
])
def test_a_known_hosts_file_goes_before_the_testbed(setting, add_keys, asked):
    command = ssh_command(device(check_host_key=setting), "ci", "site/known_hosts", add_keys)
    assert [part.split("=", 1) for part in command if "Host" in part and "=" in part] == [
        ["StrictHostKeyChecking", asked],
        ["UserKnownHostsFile", "site/known_hosts"],
        ["GlobalKnownHostsFile", "/dev/null"],
    ]


def test_a_percent_sign_in_the_file_name_is_not_a_token():
    assert "UserKnownHostsFile=50%%/known_hosts" in ssh_command(device(), "ci", "50%/known_hosts")


def test_a_host_key_is_checked_unless_the_testbed_says_otherwise():
    assert device().check_host_key is True


def with_host(host, **fields):
    """A testbed doesn't take such a host. This is what stands behind that."""
    return device(**fields).model_copy(update={"host": host})


def test_the_host_is_never_taken_for_an_option():
    command = ssh_command(with_host("-oProxyCommand=true", port=2222), "ci")
    assert command[-2:] == ["--", "-oProxyCommand=true"]
    assert command[1:5] == ["-p", "2222", "-l", "ci"]


def test_old_key_types_are_allowed_only_where_asked_for():
    assert "HostKeyAlgorithms=+ssh-rsa" not in ssh_command(device(), "ci")
    assert "HostKeyAlgorithms=+ssh-rsa" in ssh_command(device(legacy_ssh=True), "ci")


@pytest.mark.parametrize(("host", "username", "known_hosts"), [
    ("a", "ci -oX=y", None), ("a b", "ci", None), ("a", "ci", "my site/known_hosts"),
])
def test_a_space_can_not_add_an_argument(host, username, known_hosts):
    with pytest.raises(TransportError, match="with a space in it"):
        ssh_command(with_host(host), username, known_hosts)


@pytest.mark.parametrize(("fields", "said", "told"), [
    ({}, "open failed, error: 'host key verification failed'", "ssh-keygen -R '192.0.2.1'"),
    ({"port": 2222}, "error: 'host key verification failed'", "ssh-keygen -R '[192.0.2.1]:2222'"),
    ({"check_host_key": "strict"}, "'host key verification failed'", "isn't in known_hosts"),
    ({}, "password prompt seen multiple times, assuming authentication failed",
     "refused the username or password"),
    ({}, "open failed, error: 'permission denied'", "refused the username or password"),
    ({}, "error: 'could not resolve hostname'", "no host named 192.0.2.1"),
    ({}, "open failed, error: 'connection refused'", "192.0.2.1 port 22 refused the connection"),
    ({}, "error: 'no matching key exchange method found'", "legacy_ssh: true"),
    ({}, "operation failed: session.Session authenticate: open failed", "nothing answered"),
    ({}, "InputOutput: ", "nothing answered"),
    ({}, "something new", "something new"),
])
def test_a_failed_login_says_what_to_do(fields, said, told):
    assert told in _why(device(**fields), RuntimeError(said))


@pytest.mark.parametrize(("add_keys", "told"), [
    (False, "isn't in site/known_hosts, or isn't the one there"),
    (True, "ssh-keygen -R '192.0.2.1' -f site/known_hosts"),
])
def test_a_refused_key_is_looked_for_in_the_file_that_was_named(add_keys, told):
    said = RuntimeError("'host key verification failed'")
    assert told in _why(device(), said, "site/known_hosts", add_keys)


def test_a_missing_ssh_program_is_named(monkeypatch):
    pytest.importorskip("scrapli")
    monkeypatch.setattr(ssh_module.shutil, "which", lambda name: None)
    monkeypatch.setenv("PYNSV_USERNAME", "ci")
    monkeypatch.setenv("PYNSV_PASSWORD", "ci")
    with pytest.raises(TransportError, match="openssh-client"):
        SshTransport(device()).open()


# Asks for a password, then answers as the host it was called for. It starts one other program
# and no more: on a busy machine each can take a second, and a login gets ten.
FAKE_SSH = """\
#!/bin/sh
for host; do :; done
sleep 0.5
printf '%s password: ' "$host"; read -r _
printf '\\r\\n%s#' "$host"
while read -r line; do
  case "$line" in "show whoami") printf 'I am %s\\r\\n' "$host";; esac
  printf '%s#' "$host"
done
"""


@pytest.fixture
def ask(tmp_path, monkeypatch):
    """Log in to a host over a fake ssh. Returns what it says it is, and when it was let in."""
    pytest.importorskip("scrapli")
    (tmp_path / "ssh").write_text(FAKE_SSH)
    (tmp_path / "ssh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("PYNSV_USERNAME", "ci")
    monkeypatch.setenv("PYNSV_PASSWORD", "ci")

    def _ask(host, together=None):
        login = SshTransport(device(name=host, host=host, platform="eos"))
        if together:
            together.wait()
        try:
            login.open()
            let_in = time.time()
            return login.send("show whoami").strip(), let_in
        finally:
            login.close()
    return _ask


def test_logins_start_one_at_a_time_but_do_not_wait_for_each_other(ask, caplog):
    caplog.set_level(logging.INFO, logger="scrapli")
    hosts, together = [f"r{n}" for n in range(8)], threading.Barrier(8)
    with ThreadPoolExecutor(8) as pool:
        said = list(pool.map(lambda host: ask(host, together), hosts))
    assert [who for who, _ in said] == [f"I am {host}" for host in hosts]
    # Two that open a terminal at the same moment can get the same one.
    steps = ["bin.Transport open requested", _Turns.HAS_ITS_TERMINAL]
    started = [record for record in caplog.records if record.getMessage() in steps]
    assert [record.getMessage() for record in started] == steps * 8
    # And yet the last one starts before the first one is in.
    assert started[-1].created < min(let_in for _, let_in in said)


def test_a_login_that_fails_lets_the_next_one_start(ask, tmp_path):
    fake = (tmp_path / "ssh").read_text()
    (tmp_path / "ssh").write_text("#!/bin/sh\nexit 255\n")
    with pytest.raises(TransportError, match="could not connect"):
        ask("r1")
    (tmp_path / "ssh").write_text(fake)
    assert ask("r2")[0] == "I am r2"


def test_what_scrapli_logs_for_us_stays_out_of_the_log(ask, caplog):
    assert ask("r1")[0] == "I am r1"
    assert [record for record in caplog.records if record.name.startswith("scrapli")] == []


@pytest.fixture
def scrapli(monkeypatch):
    """Scrapli with a login that fails where the test says so. Lists how it was closed."""
    pytest.importorskip("scrapli")

    class Cli:
        fails: tuple[object, ...] = ()
        closed: list[bool] = []

        def __init__(self, *args, **options):
            Cli.closed.clear()

        def open(self):
            if "open" in self.fails:
                raise OSError("no such luck")

        def close(self, force):
            self.closed.append(force)
            if force in self.fails:
                raise OSError("not that either")

    monkeypatch.setattr("scrapli.Cli", Cli)
    monkeypatch.setattr(ssh_module.shutil, "which", lambda name: name)
    monkeypatch.setattr(ssh_module, "_never_closed", [])
    monkeypatch.setenv("PYNSV_USERNAME", "ci")
    monkeypatch.setenv("PYNSV_PASSWORD", "ci")
    return Cli


@pytest.mark.parametrize(("fails", "closed", "kept"), [
    ((), [False], 0),
    ((False,), [False, True], 0),       # the connection was lost: closed by force instead
    ((False, True), [False, True], 1),
    (("open",), [True], 0),             # nothing to say goodbye to, but threads to stop
    (("open", True), [True, True], 1),
])
def test_every_login_is_closed_also_one_that_failed(scrapli, fails, closed, kept):
    scrapli.fails = fails
    login = SshTransport(device())
    if "open" in fails:
        with pytest.raises(TransportError, match="r1: could not connect: no such luck"):
            login.open()
    else:
        login.open()
    login.close()
    assert scrapli.closed == closed
    assert len(ssh_module._never_closed) == kept
    login.close()       # once is enough
    assert scrapli.closed == closed
