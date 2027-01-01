# networkdoodles.pynsv

Snapshots, comparisons and checks of network state from a playbook, with
[pyNSV](https://pynsv.readthedocs.io). It works with Cisco IOS-XE, Cisco IOS-XR, Cisco NX-OS, Cisco ASA,
Arista EOS and Juniper Junos, and only sends `show` commands.

| Module | What it does |
|---|---|
| `networkdoodles.pynsv.snapshot` | Saves the state of every host of the play in one file. |
| `networkdoodles.pynsv.check` | Compares the hosts with a snapshot, holds them against checks in YAML, or both. |
| `networkdoodles.pynsv.state` | Returns the state of each host, for your own tasks. |

The role `networkdoodles.pynsv.server` installs pyNSV on a Linux server for several people, with HTTPS,
single sign-on and a vault.

It needs `pynsv[ssh]` 0.6.0 or newer on the machine that runs Ansible.
[The documentation](https://pynsv.readthedocs.io/en/latest/ansible/) has a playbook to begin with.
