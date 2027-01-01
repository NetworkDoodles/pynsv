# In a browser

`pynsv gui` shows snapshots, comparisons, checks, paths and firewall rules as pages in a browser. It is an
extra, because the commands don't need it:

```bash
pip install "pynsv[gui]"
```

This includes SSH. Look around in a made-up network first, without any device:

```bash
pynsv gui --demo
```

[![The dashboard: 4 of 7 checks failed, 48 changes on 7 devices](img/gui-dashboard.jpg)](img/gui-dashboard.jpg)

The demo has seven devices and a link that broke. Each new snapshot switches between the broken
network and the repaired one. Everything in it is gone when you stop it.

## With your own network

```bash
pynsv gui my-network
```

The pages work on the files of a folder, here `my-network`. They are the files the commands use,
so you can switch between the two:

| File | What it is |
|---|---|
| `testbed.yaml` | The devices. The page **Devices** adds one. |
| `checks.yaml` | [What must be true](checks.md). The page **Checks** adds one. |
| `baseline.json` | The snapshot everything is compared with. |
| `snapshots/` | The other snapshots, named after the time they were taken. |
| `firewalls/` | Saved configs of an ASA or FTD, for the page **Firewall**. |

If yours have other names, say so with `--testbed`, `--checks` and `--baseline`.

Start with an empty folder if you like. Add the devices, take a snapshot while all is well, and
make it the baseline. After a change, take another one. The dashboard then shows what is down,
which checks fail and which packets go somewhere else.

**Compare** lists the changes device by device:

[![48 changes, with the value before and after each](img/gui-compare.jpg)](img/gui-compare.jpg)

**Paths** draws the way of a packet, before and now:

[![A packet from edge1 used to arrive at leaf2, and now leaves through the default route](img/gui-path.jpg)](img/gui-path.jpg)

**Firewall** says what an ASA or FTD does with a connection, by a config you saved. It also lists
the rules that do nothing, and what a new version of the config lets through or blocks. An answer
can become a check with one click. [Firewalls](firewalls.md) says what to save.

[![A connection that is allowed, the way it takes, and one that a change of rules lets through](img/gui-firewall.jpg)](img/gui-firewall.jpg)

## What a snapshot reads

The usual tables: interfaces, BGP, OSPF, OSPFv3, routes and LLDP. Besides those it reads what the
baseline holds and what your checks are about. For others, such as VLANs or health, open **Read more
tables** on the page **Snapshots** and tick them.

If your checks run [Arista's own tests](anta.md), they are made while the snapshot is taken, because
they ask the switch itself. The results go in a file next to the snapshot, with the ending `.anta`.

## The login

If `PYNSV_USERNAME` and `PYNSV_PASSWORD` aren't set, in the environment or in a
[vault](vault.md), the pages ask for the login before the first snapshot. What you type there never
goes into a file. pyNSV keeps it in memory until you stop the program or choose
**Forget it**. A read-only account is enough. With an ASA in the testbed, the page also has a field
for the enable password. Leave it empty if that is the login's own. With a
[jump host](getting-started.md#through-a-jump-host), it has fields for that login. Leave them empty
if your SSH key gets you in.

pyNSV sends `show` commands here too, and nothing else. No page changes a device.

## Who can open it

Only your own machine, and only with the key in the address that `pynsv gui` prints. The key is
new each time. Without it, other programs and other websites in your browser get nothing.

`--host 0.0.0.0` lets other machines connect. Everybody with the address and the key can then see
your network, take snapshots with your login, and send results to a ServiceNow, NetBox or Nautobot
that is set up. The connection isn't encrypted, so do this only on a network you trust. For several
people, use [`pynsv serve`](server.md).

## Options

| Option | What it does |
|---|---|
| `--demo` | Shows the made-up network. |
| `--port N` | Listens there. The default is 8765, or another port if that is taken. |
| `--host ADDRESS` | Listens on another address than this machine's own. |
| `--no-browser` | Prints the address and opens nothing. |
| `--replay DIR` | Answers from recordings, without a network. |
| `--known-hosts FILE` | Keeps the devices' SSH keys in this file. |
| `--workers N` | Reads this many devices at once. The default is 10. |

## On a ServiceNow change

If the testbed [names your ServiceNow](servicenow.md), **Compare** has a field for the number of a
change. **Put it on a change** first shows the work note and the address it goes to. Nothing is sent
until you confirm it on that page.

The login comes from the same environment variables as for `pynsv check --change`. Set them before
you start `pynsv gui`. No page asks for it. The demo has no such field, because its network is made
up.

## In NetBox or Nautobot

If the testbed names one of them and [the plugin](results-in-netbox.md) is installed there,
**Compare** has a button that sends the results. It first shows what each device gets. The token
comes from the environment, as for `pynsv check --send`.

## In a pipeline and elsewhere

The page **Integrations** has the files for GitLab CI, GitHub Actions, Jenkins, cron and an MCP
client and a playbook for [Ansible](ansible.md), filled in with the names in your folder. [In a
pipeline](ci.md) explains the first four. For [ServiceNow](servicenow.md),
[SolarWinds](solarwinds.md), [SuzieQ](suzieq.md), [Infrahub](infrahub.md),
[NetBox and Nautobot](netbox.md) it has the lines for the testbed.
