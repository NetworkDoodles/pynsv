"""The point of the models: the same network state looks the same on every platform."""
import json
from pathlib import Path

import pytest

from pynsv import collectors
from pynsv.collectors._util import canonical_interface, normalize_mac
from pynsv.models import MODELS

GOLDEN = Path(__file__).parent / "golden"


def _basic(platform, feature):
    text = (GOLDEN / platform / feature / "basic" / "input.txt").read_text()
    return collectors.get(platform, feature).parse(text)


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_a_connected_route_has_the_same_shape_everywhere(platform):
    route = _basic(platform, "routes").routes["default|10.0.12.0/30"]
    assert route.protocol == "connected"
    assert (route.preference, route.metric) == (0, 0)
    (hop,) = route.next_hops
    assert hop.address is None and hop.interface


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_ecmp_next_hops_are_sorted(platform):
    case = "ecmp" if platform == "iosxe" else "basic"
    text = (GOLDEN / platform / "routes" / case / "input.txt").read_text()
    multi = [r for r in collectors.get(platform, "routes").parse(text).routes.values()
             if len(r.next_hops) > 1]
    assert multi, "fixture has no ECMP route"
    for route in multi:
        addresses = [h.address for h in route.next_hops]
        assert addresses == sorted(addresses)


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_an_established_bgp_peer_reports_prefixes_and_a_down_one_does_not(platform):
    peers = _basic(platform, "bgp").neighbors.values()
    assert any(p.state == "established" and p.prefixes_received is not None for p in peers)
    assert all(p.prefixes_received is None for p in peers if p.state != "established")


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_mac_addresses_are_normalized(platform):
    macs = [i.mac_address for i in _basic(platform, "interfaces").interfaces.values()
            if i.mac_address]
    assert macs and all(len(m) == 17 and m == m.lower() and m.count(":") == 5 for m in macs)


@pytest.mark.parametrize("name", MODELS)
def test_every_model_exports_a_json_schema(name):
    schema = MODELS[name].model_json_schema()
    assert schema["type"] == "object" and json.dumps(schema)


def test_unknown_fields_are_an_error():
    with pytest.raises(ValueError):
        MODELS["bgp"].model_validate({"neighbors": {}, "extra": 1})


@pytest.mark.parametrize("name, platform, expected", [
    ("Gi0/0/1", "iosxe", "GigabitEthernet0/0/1"), ("Te1/1/4", "iosxe", "TenGigabitEthernet1/1/4"),
    ("GigabitEthernet1", "iosxe", "GigabitEthernet1"), ("Eth1/1", "nxos", "Ethernet1/1"),
    ("Lo0", "nxos", "loopback0"), ("Po10", "nxos", "port-channel10"), ("Et3", "eos", "Ethernet3"),
    ("ge-0/0/0.0", "junos", "ge-0/0/0.0"), ("mgmt0", "nxos", "mgmt0"),
])
def test_canonical_interface(name, platform, expected):
    assert canonical_interface(name, platform) == expected


@pytest.mark.parametrize("value, expected", [
    ("5254.0012.0101", "52:54:00:12:01:01"), ("00-1C-73-AA-BB-01", "00:1c:73:aa:bb:01"),
    ("", None), ("oob-sw-01", None), (None, None),
])
def test_normalize_mac(value, expected):
    assert normalize_mac(value) == expected


def test_iosxe_refused_command_is_an_error_not_an_empty_table():
    import pytest

    from pynsv import collectors

    bgp = collectors.get("iosxe", "bgp")
    assert bgp.parse("% BGP not active\n").neighbors == {}
    with pytest.raises(collectors.ParseError):
        bgp.parse("% Invalid input detected at '^' marker.\n")
