#!/usr/bin/python
# The documentation. The work is done on the machine that runs Ansible, by the action plugin
# with the same name.
from __future__ import annotations

DOCUMENTATION = r"""
module: snapshot
short_description: Save the state of the network in a file
version_added: "0.5.0"
description:
  - Reads interfaces, BGP, OSPF, OSPFv3, routes and LLDP of every host of the play, and saves them
    in one file on the machine that runs Ansible.
  - M(networkdoodles.pynsv.check) compares the network with it later.
options:
  dest:
    description: The file to write. A relative path starts at the playbook.
    type: path
    required: true
  features:
    description: What to read, for example C([interfaces, bgp]). By default everything.
    type: list
    elements: str
  genie:
    description: Other show commands to keep, parsed by Genie. Needs C(pynsv[genie]).
    type: list
    elements: str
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
- name: Save the state before the change
  networkdoodles.pynsv.snapshot:
    dest: before.json
"""

RETURN = r"""
dest:
  description: The file.
  returned: always
  type: str
hosts:
  description: The hosts that were read.
  returned: always
  type: list
  elements: str
"""
