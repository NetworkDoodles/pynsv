#!/usr/bin/python
# The documentation. The work is done on the machine that runs Ansible, by the action plugin
# with the same name.
from __future__ import annotations

DOCUMENTATION = r"""
module: check
short_description: Compare the network with a snapshot, or hold it against checks
version_added: "0.5.0"
description:
  - Reads what the baseline holds and what the checks are about, from every host of the play.
  - Fails if something changed, a check failed, or not everything could be read. Timers, uptimes
    and traffic counters don't count as changes.
options:
  baseline:
    description: A snapshot to compare with. This or O(checks) is needed.
    type: path
  checks:
    description: Files, or folders of them, that say in YAML what must be true.
    type: list
    elements: path
  snapshot:
    description: Look at this snapshot, and at no host.
    type: path
  save:
    description: Keep what was read, as a snapshot.
    type: path
  reports:
    description: Reports to write. The name says which kind, C(.html), C(.md), C(.xml) (JUnit),
      C(.json) or C(.txt).
    type: list
    elements: path
  hosts:
    description:
      - The hosts to read. By default all of the play.
      - For a play on C(localhost), for example C({{ groups['switches'] }}).
    type: list
    elements: str
  known_hosts:
    description:
      - A file with the SSH keys of the hosts, instead of the user's own C(known_hosts).
      - M(networkdoodles.pynsv.snapshot) and M(networkdoodles.pynsv.state) add a key that isn't in
        it yet. M(networkdoodles.pynsv.check) logs in only to a host whose key is in it.
    type: path
  workers:
    description: How many hosts to read at once.
    type: int
    default: 10
  replay:
    description: A folder of recordings to answer from, without a network.
    type: path
  executable:
    description: The C(pynsv) command, if it isn't on the path. It may be in a virtual
      environment of its own.
    type: str
    default: pynsv
requirements:
  - pynsv[ssh] >= 0.6.0 on the machine that runs Ansible
notes:
  - Only C(show) commands are sent. No host is changed.
  - The platform is C(ansible_network_os), or C(pynsv_platform) if that is set. The address, the
    port and the login are C(ansible_host), C(ansible_port), C(ansible_user) and
    C(ansible_password). Without a login there, C(PYNSV_USERNAME) and C(PYNSV_PASSWORD) are used.
  - C(pynsv_port), C(pynsv_check_host_key), C(pynsv_legacy_ssh) and C(pynsv_jump) of a host are
    the options C(port), C(check_host_key), C(legacy_ssh) and C(jump) of a pyNSV testbed.
  - This runs once for the whole play, and not once for each host.
author:
  - David Henderson (@networkdoodles)
"""

EXAMPLES = r"""
- name: Nothing else changed, and what must be true is true
  networkdoodles.pynsv.check:
    baseline: before.json
    checks: [checks.yaml]
    reports: [change.html]

- name: Look at the differences without stopping
  networkdoodles.pynsv.check:
    baseline: before.json
  register: found
  failed_when: false
"""

RETURN = r"""
changes:
  description: What is different from the baseline.
  returned: when the network could be compared or checked
  type: list
  elements: dict
  sample:
    - {device: leaf1, feature: bgp, kind: changed, key: "default|10.0.12.2", field: state,
       before: established, after: idle}
not_compared:
  description: The tables that couldn't be compared, and why.
  returned: when the network could be compared or checked
  type: list
  elements: dict
failed_checks:
  description: The checks that failed, for each device, and why.
  returned: when the network could be compared or checked
  type: list
  elements: dict
  sample:
    - {check: Every BGP session is up, device: leaf1, outcome: failed,
       why: ["BGP neighbour 10.0.12.2: state is idle, not established"]}
not_checked:
  description: The checks that couldn't be made, for each device.
  returned: when the network could be compared or checked
  type: list
  elements: dict
written:
  description: The reports and the snapshot that were written.
  returned: when the network could be compared or checked
  type: list
  elements: str
"""
