# With Ansible

The collection `networkdoodles.pynsv` looks at the network before and after a change, from the
playbook that makes the change. It uses the hosts and logins of your Ansible inventory, so there is
no second list of devices. It only sends `show` commands.

## Install

```bash
pip install "pynsv[ssh]"
ansible-galaxy collection install \
  "git+https://gitlab.com/networkdoodles/pynsv.git#/ansible_collections/networkdoodles/pynsv,v0.6.0"
```

Both go on the machine that runs Ansible. It needs pyNSV 0.6.0 and ansible-core 2.15, or newer.
pyNSV can also be in a virtual environment of its own; give the path of the command as
`executable`.

## Before and after a change

```yaml
- hosts: network
  gather_facts: false
  tasks:
    - name: Save the state before the change
      networkdoodles.pynsv.snapshot:
        dest: before.json

    - name: Make the change
      arista.eos.eos_config:
        src: change.cfg

    - name: Give routing time to settle
      ansible.builtin.pause:
        seconds: 60

    - name: Nothing else changed, and what must be true is true
      networkdoodles.pynsv.check:
        baseline: before.json
        checks: [checks.yaml]
        reports: [change.html]
```

The last task fails if something is different, and its message says what. If the change is meant to
change something, leave `baseline` out and write [what must be true](checks.md) instead. To
decide in the playbook, add `register: found` and `failed_when: false`, and look at
`found.changes` and `found.failed_checks`.

To see it without a network, run the recorded example from a clone of the repository:

```bash
cd examples/ansible
ANSIBLE_COLLECTIONS_PATH=../.. ansible-playbook -i inventory.yml change.yml \
  -e before=../prepost/recordings/before -e after=../prepost/recordings/after
```

## The modules

| Module | What it does | Runs |
|---|---|---|
| `snapshot` | Saves the state of the network in one file. | once for the play |
| `check` | Compares with a snapshot, makes checks, or both. | once for the play |
| `state` | Returns the state of a host, for your own tasks. | for each host |

`ansible-doc networkdoodles.pynsv.check` lists the options. `state` gives the same
[fields](models.md) on every platform:

```yaml
- networkdoodles.pynsv.state:
    features: [bgp]
  register: found

- ansible.builtin.assert:
    that: >-
      found.state.bgp.values() | selectattr('state', 'eq', 'established') | length >= 2
```

## What it takes from the inventory

| Variable | Used for |
|---|---|
| `ansible_host` | The address. |
| `ansible_network_os` | The platform: IOS, IOS-XR, NX-OS, ASA, EOS or Junos. `pynsv_platform` goes first. |
| `ansible_user`, `ansible_password` | The login. Without them, `PYNSV_USERNAME` and `PYNSV_PASSWORD` in the environment. |
| `ansible_become_password` | The enable password of an ASA, if it isn't the login's own. |
| `ansible_port` | The SSH port, unless the connection is an API. `pynsv_port` goes first. |
| `pynsv_check_host_key`, `pynsv_legacy_ssh`, `pynsv_jump` | The options of the same name in a [testbed](getting-started.md). |

Passwords from Ansible Vault work. They go to pyNSV in its environment, and into no file.

pyNSV checks SSH keys itself, whatever `host_key_checking` is in Ansible. `known_hosts` keeps them
in a file of your own: `snapshot` collects them and `check` insists on them.

## pyNSV on a server

From the release after 0.6.0 on, the collection has the role `networkdoodles.pynsv.server` too. It installs
[the server](advanced-install.md#with-ansible) for several people.

## Good to know

- A host that failed earlier in the play is no longer read. `check` then says that it couldn't be
  compared, and fails. The same goes for `--limit` with a baseline of all hosts.
- `snapshot` and `check` read the hosts side by side in one task, so they don't work with the
  strategy `free`. `workers` says how many at once.
- With `--check`, `snapshot` is skipped, and `check` looks but writes no reports.
