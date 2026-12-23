"""A pre/post change check: nothing that was working before the change may be broken after.

Take the baseline before the change:

    netplumb learn --testbed testbed.yaml --replay recordings/before -o baseline.json

Then, after the change (here, replayed from the second recording):

    pytest --testbed testbed.yaml --replay recordings/after

Against real devices, drop ``--replay``.
"""
from pathlib import Path

from netplumb.snapshot import Snapshot

BASELINE = Snapshot.load(Path(__file__).parent / "baseline.json")


def test_bgp_sessions_still_established(device, learn):
    before = BASELINE.devices[device.name].features["bgp"]["neighbors"]
    now = learn(device, "bgp").neighbors
    lost = [key for key, peer in before.items()
            if peer["state"] == "established"
            and (key not in now or now[key].state != "established")]
    assert not lost, f"{device.name}: BGP sessions no longer established: {', '.join(lost)}"


def test_interfaces_still_up(device, learn):
    before = BASELINE.devices[device.name].features["interfaces"]["interfaces"]
    now = learn(device, "interfaces").interfaces
    down = [name for name, port in before.items()
            if port["oper_up"] and (name not in now or not now[name].oper_up)]
    assert not down, f"{device.name}: interfaces that were up are now down: {', '.join(down)}"
