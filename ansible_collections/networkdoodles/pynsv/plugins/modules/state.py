#!/usr/bin/python
# The documentation. The work is done on the machine that runs Ansible, by the action plugin
# with the same name.
from __future__ import annotations

DOCUMENTATION = r"""
module: state
short_description: Return the state of a host
version_added: "0.5.0"
description:
  - Reads interfaces, BGP, OSPF, OSPFv3, routes or LLDP, with the same fields on every platform.
  - Unlike the other modules, this runs for each host.
options:
  features:
    description: What to read, for example C([interfaces, bgp]). By default everything.
    type: list
    elements: str
  known_hosts:
    description:
      - A file with the SSH keys of the hosts, instead of the user's own C(known_hosts).
      - M(networkdoodles.pynsv.snapshot) and M(networkdoodles.pynsv.state) add a key that isn't in
        it yet. M(networkdoodles.pynsv.check) logs in only to a host whose key is in it.
    type: path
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
author:
  - David Henderson (@networkdoodles)
"""

EXAMPLES = r"""
- name: Read the BGP sessions
  networkdoodles.pynsv.state:
    features: [bgp]
  register: found

- name: At least two of them are up
  ansible.builtin.assert:
    that: >-
      found.state.bgp.values() | selectattr('state', 'eq', 'established') | length >= 2
"""

RETURN = r"""
state:
  description:
    - One table for each feature, with a row for each interface, neighbour or route.
    - U(https://pynsv.readthedocs.io/en/latest/models/) has every field.
  returned: when the host answered
  type: dict
unsupported:
  description: The features this platform doesn't have, and why.
  returned: when the host answered
  type: dict
errors:
  description: What couldn't be read, and why.
  returned: when the host answered
  type: dict
"""
