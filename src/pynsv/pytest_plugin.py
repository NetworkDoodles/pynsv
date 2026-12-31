"""pytest plugin: run tests against a testbed, live or from a recording.

    pytest --testbed lab.yaml                       # live, over SSH
    pytest --testbed lab.yaml --record recordings   # live, and save what devices said
    pytest --testbed lab.yaml --replay recordings   # no network

A test that takes ``device`` runs once per device in the testbed.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from .inventory import Device, Testbed, load_testbed
from .models import FeatureModel
from .replay import RecordingTransport, ReplayTransport
from .snapshot import collect
from .transport import Transport, TransportFactory

_TESTBED = pytest.StashKey[Testbed | None]()
_FACTORY = pytest.StashKey[TransportFactory]()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("pynsv")
    group.addoption("--testbed", help="testbed file (YAML or CSV)")
    group.addoption("--replay", metavar="DIR", help="answer from recordings in DIR; no network")
    group.addoption("--record", metavar="DIR", help="save what devices say into DIR")
    group.addoption("--known-hosts", metavar="FILE",
                    help="log in only to a device whose SSH key is in FILE")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "live: needs real devices; runs only with --testbed and without --replay")
    if config.getoption("--replay") and config.getoption("--record"):
        raise pytest.UsageError("--replay and --record can't be used together")
    path = config.getoption("--testbed")
    try:
        config.stash[_TESTBED] = load_testbed(path) if path else None
        config.stash[_FACTORY] = make_factory(
            config.getoption("--replay"), config.getoption("--record"),
            config.getoption("--known-hosts"))
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if "device" in metafunc.fixturenames:
        testbed = metafunc.config.stash[_TESTBED]
        devices = list(testbed.devices.values()) if testbed else []
        metafunc.parametrize("device", devices, ids=[d.name for d in devices])


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.stash[_TESTBED] is not None and not config.getoption("--replay"):
        return
    skip = pytest.mark.skip(reason="live test: needs --testbed and no --replay")
    for item in items:
        # Not `"live" in item.keywords`: that also matches a folder or file named "live".
        if item.get_closest_marker("live"):
            item.add_marker(skip)


def make_factory(replay: str | None = None, record: str | None = None,
                 known_hosts: str | None = None, add_keys: bool = False) -> TransportFactory:
    """The transport for each device: a recording, or SSH (optionally recorded).

    ``known_hosts`` and ``add_keys`` are explained at ``SshTransport``.
    """
    if known_hosts is not None and not replay:      # say it once, before any device is read
        if add_keys:
            Path(known_hosts).open("ab").close()
        elif not Path(known_hosts).is_file():
            raise ValueError(f"no file '{known_hosts}' with the devices' SSH keys. "
                             "pynsv learn --known-hosts FILE collects them")

    def factory(device: Device) -> Transport:
        if replay:
            return ReplayTransport(replay, device.name)
        from .transport.ssh import ssh_transport
        live = ssh_transport(device, known_hosts, add_keys)
        return RecordingTransport(live, record, device.name) if record else live
    return factory


@pytest.fixture(scope="session")
def testbed(pytestconfig: pytest.Config) -> Testbed:
    found = pytestconfig.stash[_TESTBED]
    if found is None:
        pytest.skip("needs --testbed")
    return found


@pytest.fixture(scope="session")
def _connect(pytestconfig: pytest.Config) -> Iterator[Callable[[Device], Transport]]:
    """One open connection per device, shared by everything in the run."""
    factory = pytestconfig.stash[_FACTORY]
    connections: dict[str, Transport] = {}

    def connect(device: Device) -> Transport:
        if device.name not in connections:
            transport = factory(device)
            transport.open()
            connections[device.name] = transport
        return connections[device.name]

    yield connect
    for transport in connections.values():
        transport.close()


@pytest.fixture(scope="session")
def learn(_connect: Callable[[Device], Transport]) -> Callable[[Device, str], FeatureModel]:
    """``learn(device, "bgp")`` returns that feature's model."""
    def _learn(device: Device, feature: str) -> FeatureModel:
        return collect(device, feature, _connect(device))
    return _learn


@pytest.fixture(scope="session")
def genie(_connect: Callable[[Device], Transport]) -> Callable[[Device, str], dict[str, Any]]:
    """``genie(device, "show version")`` runs a command and returns Genie's parse of it.

    For commands pyNSV has no collector for. Needs the ``genie`` extra.
    """
    from . import genie as adapter

    def _genie(device: Device, command: str) -> dict[str, Any]:
        return adapter.run(device, command, _connect(device))
    return _genie
