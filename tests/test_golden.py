"""Every folder under tests/golden is a test case: device output in, model out.

    tests/golden/<platform>/<feature>/<case>/input.txt       raw device output
    tests/golden/<platform>/<feature>/<case>/expected.json   the normalized model
    tests/golden/<platform>/<feature>/<case>/context.txt     output of the collector's
                                                             second command, if it has one

To add a case, drop in input.txt and run with PYNSV_UPDATE_GOLDEN=1 to write
expected.json. Read the result before committing it: the file is the claim.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from pynsv import collectors
from pynsv.models import FEATURES, MORE_FEATURES

GOLDEN = Path(__file__).parent / "golden"
CASES = sorted(p.parent for p in GOLDEN.glob("*/*/*/input.txt"))


@pytest.mark.parametrize("case", CASES, ids=lambda p: "/".join(p.parts[-3:]))
def test_golden(case: Path) -> None:
    platform, feature = case.parts[-3], case.parts[-2]
    context = case / "context.txt"
    model = collectors.get(platform, feature).read(
        (case / "input.txt").read_text(), context.read_text() if context.exists() else "")
    actual = model.model_dump(mode="json")
    expected_file = case / "expected.json"
    if os.environ.get("PYNSV_UPDATE_GOLDEN"):
        expected_file.write_text(json.dumps(actual, indent=2) + "\n")
    assert expected_file.exists(), "no expected.json; run with PYNSV_UPDATE_GOLDEN=1"
    assert actual == json.loads(expected_file.read_text())


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
@pytest.mark.parametrize("feature", FEATURES)
def test_every_pair_has_a_collector_and_two_cases(platform: str, feature: str) -> None:
    if (platform, feature) == ("asa", "lldp"):      # it doesn't speak LLDP
        with pytest.raises(LookupError):
            collectors.get(platform, feature)
        return
    collectors.get(platform, feature)
    _two_cases(platform, feature)


@pytest.mark.parametrize("feature", MORE_FEATURES)
def test_the_other_features_have_two_cases_where_they_are_read(feature: str) -> None:
    platforms = {one.platform for one in collectors.available() if one.feature == feature}
    # No Junos output to build from yet. IOS-XR is a router, and has no table of VLANs.
    switches = {"eos", "iosxe", "nxos"}
    assert platforms == {
        "vxlan": {"eos", "nxos"}, "failover": {"asa"}, "vpn": {"asa"},
        "vlans": switches, "spanning_tree": switches,
        "arp": switches | {"iosxr", "asa"}, "health": switches | {"iosxr", "asa"},
    }.get(feature, switches | {"iosxr"})
    for platform in platforms:
        _two_cases(platform, feature)


def _two_cases(platform: str, feature: str) -> None:
    cases = [c for c in CASES if c.parts[-3:-1] == (platform, feature)]
    assert len(cases) >= 2, f"{platform}/{feature} has {len(cases)} golden case(s); needs two"
