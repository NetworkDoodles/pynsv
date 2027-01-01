![pyNSV](https://pynsv.readthedocs.io/en/latest/img/pynsv-banner.png)

# pyNSV

Network State Verification for Python. pyNSV logs in to devices from several
vendors, reads their state with `show` commands, turns it into the same model on
every platform, and lets you snapshot it, diff it, and check it, with a list of
checks in YAML or from pytest.

It is open source all the way down: no compiled core, and every parser is a
short function you can read and fix.

Documentation: <https://pynsv.readthedocs.io>

> **Status: early.** All six platforms have been run against real devices or lab
> images, with live BGP, OSPF and LLDP, and their test cases include output
> captured from them: IOS-XE (Catalyst 9300, Catalyst 9800, 2960X on IOS 15.2,
> IOSv, IOL), IOS-XR (XRv 9000 7.4), ASA (ASAv 9.24), NX-OS (Nexus 9000v 9.3), EOS (cEOS 4.37)
> and Junos (Junos OS Evolved 26.2 on vJunosEvolved, Junos 26.2 on vJunos-router). SRX and EX have
> not been tested.

## What it reads

| Feature | Cisco IOS-XE | Cisco IOS-XR | Cisco ASA | Cisco NX-OS | Arista EOS | Juniper Junos |
|---|---|---|---|---|---|---|
| Interfaces | text | text | text | JSON | JSON | JSON |
| BGP neighbours | text | text | text | JSON | JSON | JSON |
| OSPF neighbours | text | text | text | JSON | JSON | JSON |
| OSPFv3 neighbours | text | text | text | JSON | JSON | JSON |
| Routing table | text | text | text | JSON | JSON | JSON |
| LLDP neighbours | text | text | no | JSON | JSON | JSON |

IOS-XE text is parsed with [ntc-templates](https://github.com/networktocode/ntc-templates),
and IOS-XR and ASA text by pyNSV itself. The others use the device's own JSON. `pynsv collectors` lists the exact
command each one sends. [docs/models.md](https://pynsv.readthedocs.io/en/latest/models/) describes every field, and
[docs/platforms.md](https://pynsv.readthedocs.io/en/latest/platforms/) lists what each platform was tested on
and what it can't report.

pyNSV only reads. It refuses to send anything that isn't a single `show`
command, and it never enters config mode.

## Install

```bash
pip install pynsv              # models, snapshots, diffs, the pytest plugin, replay
pip install "pynsv[ssh]"       # adds SSH, for talking to real devices
pip install "pynsv[genie]"     # adds Genie's parser library for other show commands
pip install "pynsv[gui]"       # adds pages in a browser, with SSH
pip install "pynsv[anta]"      # adds Arista's own tests, with SSH
pip install "pynsv[mcp]"       # adds the MCP server, pynsv-mcp (from 0.2.0)
pip install "pynsv[vault]"     # adds the encrypted file for logins (from 0.6.0)
pip install "pynsv[server]"    # adds pages for several people, with sign-on (from 0.6.0)
```

Python 3.11 or newer.

## Try it without a network

The example replays recorded output for two devices, before and after a change
that takes down a link. It lives in the repository, so this part starts from a
clone.

```bash
git clone https://gitlab.com/networkdoodles/pynsv.git && cd pynsv
uv sync
cd examples/prepost

# Compare two points in time
uv run pynsv learn --testbed testbed.yaml --replay recordings/after -o after.snapshot.json
uv run pynsv diff baseline.json after.snapshot.json
```

```
leaf1  bgp  ~ neighbors / default|10.0.12.2 / address_families / ipv4 / prefixes_received: 12 -> None
leaf1  bgp  ~ neighbors / default|10.0.12.2 / state: 'established' -> 'idle'
leaf1  interfaces  ~ interfaces / Ethernet1 / oper_up: True -> False
leaf1  interfaces  ^ interfaces / Management1 / in_errors: 0 -> 17
r1  interfaces  ^ interfaces / GigabitEthernet1 / in_errors: 3 -> 9

5 changes.
```

The two lines marked `^` are error counters that went up, on ports the change
didn't touch. A diff always lists those. A counter that stayed or fell is left
out unless you pass `--include-volatile`.

The same check as a test, which fails on the device that changed:

```bash
uv run pytest --testbed testbed.yaml --replay recordings/after
```

## Against real devices

```yaml
# lab.yaml
devices:
  leaf1:
    host: 192.0.2.11
    platform: eos        # iosxe, iosxr, nxos, asa, eos or junos
```

```bash
pip install "pynsv[ssh]"
export PYNSV_USERNAME=... PYNSV_PASSWORD=...
pynsv learn --testbed lab.yaml --record recordings/today -o today.snapshot.json
```

Passwords are read from the environment, or from an
[encrypted vault](https://pynsv.readthedocs.io/en/latest/vault/), and are not accepted in the testbed
file. `--record` saves what each device said, with passwords and keys removed,
so the run can be replayed later or turned into a test case. Read a recording
before you share it: the scrubbing is a safety net, not a guarantee.

Three things real networks need:

- **Old switches.** IOS 15 and older only offer SHA-1 key exchange and `ssh-rsa`
  host keys. Add `legacy_ssh: true` to that device in the testbed; it applies to
  that device only.
- **Host keys.** pyNSV remembers a device's SSH key the first time it logs in, in
  `~/.ssh/known_hosts`, and refuses to log in if the key is a different one later.
  `check_host_key: strict` also refuses a device whose key isn't known yet. A lab
  node gets new keys whenever it is rebuilt: set `check_host_key: false` for it,
  and leave the check on for anything real.
  `--known-hosts FILE` keeps the keys in a file of your own, for a pipeline.
- **Features a device doesn't have.** A switch with no BGP in its image answers
  `% Invalid input`. That is reported as "not supported" in the snapshot and is
  not a failure.

Behind a [jump host](https://pynsv.readthedocs.io/en/latest/getting-started/#through-a-jump-host)?
Add `jump: bastion.example.net` to the testbed. pyNSV also runs
[on Windows](https://pynsv.readthedocs.io/en/latest/getting-started/#on-windows).

## In a browser

```bash
pip install "pynsv[gui]"
pynsv gui --demo
```

![The dashboard of pynsv gui](https://pynsv.readthedocs.io/en/latest/img/gui-dashboard.jpg)

This opens a dashboard with a made-up network. `pynsv gui FOLDER` does the same for yours: take
snapshots, see what changed, make checks and follow packets, without writing any code. It runs on
your own machine and only that machine can open it.
[In a browser](https://pynsv.readthedocs.io/en/latest/gui/) has the details.

## Checks in YAML

From 0.5.0, a file can say what must be true on your network, without any Python:

```yaml
checks:
  - name: The uplink of leaf1 is up and goes to spine1
    devices: leaf1
    interfaces:
      Ethernet1: {oper_up: true, mtu: {at_least: 9000}}
    lldp:
      Ethernet1: {remote_system_name: spine1*}

  - name: Every OSPF neighbour is up
    ospf:
      every: {state: [full, 2way]}
```

```bash
pynsv check --checks checks.yaml --testbed testbed.yaml
```

```
failed  The uplink of leaf1 is up and goes to spine1
    leaf1  interface Ethernet1: oper_up is false, not true
passed  Every OSPF neighbour is up

1 of 2 checks failed.
```

A device that didn't answer never counts as a pass. Neither does a table with nothing
in it, unless the file says that none will do. See
[docs/checks.md](https://pynsv.readthedocs.io/en/latest/checks/).

## Writing tests

A test that takes `device` runs once per device in the testbed. `learn` returns
a feature's model.

```python
def test_no_bgp_session_is_down(device, learn):
    down = [p.address for p in learn(device, "bgp").neighbors.values()
            if p.admin_up and p.state != "established"]
    assert not down, f"{device.name}: BGP down to {', '.join(down)}"
```

`admin_up` leaves out the neighbours that are shut down in the config on
purpose.

```bash
pytest --testbed lab.yaml                        # live, over SSH
pytest --testbed lab.yaml --record recordings    # live, and keep what devices said
pytest --testbed lab.yaml --replay recordings    # no network
```

Mark a test `@pytest.mark.live` if it only makes sense against real devices; it
is skipped under `--replay`.

## In a pipeline

`pynsv check` reads the devices, compares them with a baseline and writes reports
a CI system can show:

```bash
pynsv check --testbed testbed.yaml --baseline baseline.json \
  --report pynsv.xml --report pynsv.html
```

It exits with 1 when something changed and with 2 when something couldn't be
read, so a device that didn't answer never passes. A report can be JUnit, HTML,
Markdown, JSON or text. `--checks checks.yaml` puts your own checks in the same
run and the same report.

From 0.5.0, a GitLab component does all of that:

```yaml
include:
  - component: gitlab.com/networkdoodles/pynsv/check@v0.6.0
    inputs:
      tags: [lab]                 # a runner that reaches the devices
```

So does a GitHub Action:

```yaml
- uses: NetworkDoodles/pynsv@v0.6.0
  env:
    PYNSV_USERNAME: ${{ secrets.PYNSV_USERNAME }}
    PYNSV_PASSWORD: ${{ secrets.PYNSV_PASSWORD }}
```

[docs/ci.md](https://pynsv.readthedocs.io/en/latest/ci/) says what to get ready
first, and has a job for Jenkins.

## Devices from NetBox or Nautobot

```yaml
# testbed.yaml
netbox:
  url: https://netbox.example.com
  filters: {site: ams}
```

The token is in `NETBOX_TOKEN`. [From NetBox or
Nautobot](https://pynsv.readthedocs.io/en/latest/netbox/) has the options. With [a
plugin](https://pynsv.readthedocs.io/en/latest/results-in-netbox/), `pynsv check --send` shows its
results on the page of each device.

The devices can also come from
[SolarWinds](https://pynsv.readthedocs.io/en/latest/solarwinds/),
[SuzieQ](https://pynsv.readthedocs.io/en/latest/suzieq/),
[Infrahub](https://pynsv.readthedocs.io/en/latest/infrahub/) or the CMDB of
[ServiceNow](https://pynsv.readthedocs.io/en/latest/servicenow/), and `pynsv check --change
CHG0030001` puts the outcome and the report on a change.

## With Ansible

The collection `networkdoodles.pynsv` does the same from a playbook, with the hosts of your
inventory:

```yaml
- networkdoodles.pynsv.check:
    baseline: before.json
    checks: [checks.yaml]
```

[With Ansible](https://pynsv.readthedocs.io/en/latest/ansible/) shows a whole change.

## Paths

From 0.5.0, pyNSV follows packets through a snapshot, by the routing table each device
had. `pynsv paths` lists what loops or gets lost, and with two snapshots what a change
did to every path. `pynsv trace` shows all the ways from one device to one address:

```bash
cd examples/paths
pynsv paths before.json after.json
pynsv trace after.json leaf1 10.0.20.5
```

```
10.0.20.5 from leaf1 goes round in a loop on some of its ways

  leaf1   0.0.0.0/0 bgp           to spine1 (10.0.254.4 on Ethernet49)
                                  to spine2 (10.0.254.8 on Ethernet50)
  spine1  10.0.20.0/24 bgp        to leaf2 (10.0.254.7 on Ethernet3)
  spine2  0.0.0.0/0 static        to edge1 (10.0.254.2 on Ethernet1)
  leaf2   10.0.20.0/24 connected  directly connected on Vlan20
  edge1   10.0.0.0/16 static      to spine1 (10.0.254.1 on GigabitEthernet0/0/1)
                                  to spine2 (10.0.254.3 on GigabitEthernet0/0/2)
```

It needs no server and sends nothing. See
[docs/paths.md](https://pynsv.readthedocs.io/en/latest/paths/).

A check can say where packets must go, and `pynsv check` then tests that on the devices:

```yaml
checks:
  - name: Users on leaf1 reach the servers, over both spines
    devices: leaf1
    paths:
      10.0.20.5: {arrives: leaf2, ways: 2}
```

## Firewall rules

From 0.5.0, pyNSV also reads the saved config of a Cisco ASA or FTD. It says what the
firewall does with a connection, which rules can never match, and what a change
of rules lets through or blocks:

```bash
cd examples/firewall
pynsv flow edge.cfg 203.0.113.50 198.51.100.10 tcp/443
pynsv rules edge.cfg
pynsv rules edge.cfg edge.new.cfg
```

```
edge.cfg to edge.new.cfg: 1 change

Now allowed
  DMZ_IN line 3: permit tcp any object BACKUP
    tcp from any IPv4 to 10.0.0.30, arriving on dmz
      before: DMZ_IN line 2: deny ip any object-group INTERNAL log
```

It needs no login and no server, and sends nothing to the firewall. See
[docs/firewalls.md](https://pynsv.readthedocs.io/en/latest/firewalls/).

## Other commands

VLANs, port-channels, spanning tree, ARP, HSRP and VRRP, and IS-IS are read when you ask
for them with `pynsv learn --also`, or when a check is about them. See
[Models](https://pynsv.readthedocs.io/en/latest/models/#more-tables).

For commands outside those tables, `pip install "pynsv[genie]"` adds
Genie's open parser library, without pyATS:

```python
def test_running_the_approved_release(device, genie):
    if device.platform == "iosxe":
        assert genie(device, "show version")["version"]["version"] == "17.18.2"
```

Those results are Genie's own dicts, not pyNSV models. See
[docs/genie.md](https://pynsv.readthedocs.io/en/latest/genie/).

## From an MCP client

`pip install "pynsv[mcp,ssh]"` adds `pynsv-mcp`, a server that gives an MCP
client the same reads, snapshots and diffs as tools:

```json
{
  "mcpServers": {
    "pynsv": {
      "command": "pynsv-mcp",
      "env": {"PYNSV_TESTBED": "/home/me/lab.yaml",
              "PYNSV_SNAPSHOT_DIR": "/home/me/pynsv-snapshots"}
    }
  }
}
```

It is built around the check before and after a change: `pynsv_take_snapshot`
before, `pynsv_check_baseline` after. Like the rest of pyNSV it only sends
`show` commands. The testbed and the snapshot directory come from the server's
own configuration, never from the client, and the testbed can be a pyATS file.
Point `PYNSV_CHECKS` at your checks and `PYNSV_FIREWALL_DIR` at saved firewall
configs, and it can use those too.
See [docs/mcp.md](https://pynsv.readthedocs.io/en/latest/mcp/).

## What it doesn't do yet

- Push configuration, reload devices or load images.
- Handle dual-supervisor or stacked devices specially.
- gNMI, NETCONF or REST transports.

## Contributing

The most useful thing you can send is real device output and what it should
normalize to. See [CONTRIBUTING.md](https://gitlab.com/networkdoodles/pynsv/-/blob/main/CONTRIBUTING.md).

Issues and merge requests go to [GitLab](https://gitlab.com/networkdoodles/pynsv).
The GitHub repository is a read-only mirror.

[CHANGELOG.md](https://gitlab.com/networkdoodles/pynsv/-/blob/main/CHANGELOG.md) lists what changed in each release.

## Licence

Apache-2.0. The fonts of the pages in the browser are under the
[SIL Open Font License](src/pynsv/gui/static/fonts/OFL.txt).
