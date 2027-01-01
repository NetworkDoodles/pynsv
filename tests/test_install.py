"""The files of the advanced install fit together, and with pynsv serve."""
import re
from pathlib import Path

import pytest

pytest.importorskip("starlette")
pytest.importorskip("joserfc")

import yaml  # noqa: E402

from pynsv.gui import settings  # noqa: E402

TOP = Path(__file__).parent.parent
SERVER = TOP / "server"


def read(name):
    return (SERVER / name).read_text(encoding="utf-8")


def test_the_settings_it_comes_with_are_right():
    found = settings.load(SERVER / "server.yaml")
    unit = read("pynsv.service")
    assert "/etc/pynsv/server.yaml" in unit and found.port == 443
    # What the service writes is where it may write
    for path in (found.folder, found.vault, found.known_hosts):
        assert path.startswith("/var/lib/pynsv/")
    assert found.audit_log.startswith("/var/log/pynsv/") and found.audit_log in read(
        "pynsv.logrotate")
    for path in (found.vault_key, found.certificate, found.certificate_key):
        assert path.startswith("/etc/pynsv/")
    for name in ("pynsv-admin", "Dockerfile"):
        assert f"PYNSV_VAULT={found.vault}" in read(name)
        assert f"PYNSV_VAULT_KEY_FILE={found.vault_key}" in read(name)


@pytest.mark.parametrize("line", [
    "User=pynsv", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes",
    "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "SystemCallFilter=@system-service",
    "RestartPreventExitStatus=2"])
def test_the_service_stays_locked_down(line):
    assert line in read("pynsv.service").splitlines()


def test_the_container_stays_locked_down():
    one = yaml.safe_load(read("compose.yaml"))["services"]["pynsv"]
    assert one["read_only"] and one["cap_drop"] == ["ALL"]
    assert one["security_opt"] == ["no-new-privileges:true"]
    assert "./etc:/etc/pynsv:ro" in one["volumes"]
    last = read("Dockerfile").rpartition("\nFROM ")[2]
    assert re.search(r"^USER 10001:10001$", last, re.M)
    # A testbed or a snapshot that lies around doesn't end up in an image
    assert read("Dockerfile.dockerignore").splitlines()[1] == "*"


def test_root_stays_out_of_what_the_service_can_change():
    """In a folder of the service's user, a link to anywhere can be in the place of a file. Root
    would follow it, and give that user whatever is there."""
    script = read("install.sh")
    for line in script.splitlines():
        if re.search(r"/var/lib/pynsv/|/etc/pynsv/", line) and not line.startswith("#"):
            assert line.strip().startswith("as_pynsv "), line
    assert "--reuid=pynsv --regid=pynsv --clear-groups" in script
    guide = (TOP / "docs" / "advanced-install.md").read_text(encoding="utf-8")
    assert not re.search(r"sudo (install|cp|mv) .*/var/lib/pynsv/", guide)


@pytest.mark.parametrize("name", ["install.sh", "Dockerfile"])
def test_ssh_finds_no_settings_the_service_wrote(name):
    """ssh looks in the home of the user it runs as, and a ProxyCommand there is a program."""
    assert "--home-dir /opt/pynsv " in read(name)
