# In a browser

`pynsv gui` shows snapshots, comparisons, checks and paths as pages in a browser. It is an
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

If yours have other names, say so with `--testbed`, `--checks` and `--baseline`.

Start with an empty folder if you like. Add the devices, take a snapshot while all is well, and
make it the baseline. After a change, take another one. The dashboard then shows what is down,
which checks fail and which packets go somewhere else.

**Compare** lists the changes device by device:

[![48 changes, with the value before and after each](img/gui-compare.jpg)](img/gui-compare.jpg)

**Paths** draws the way of a packet, before and now:

[![A packet from edge1 used to arrive at leaf2, and now leaves through the default route](img/gui-path.jpg)](img/gui-path.jpg)

## The login

A login never goes into a file. If `PYNSV_USERNAME` and `PYNSV_PASSWORD` aren't set, the pages ask
for the login before the first snapshot and keep it in memory until you stop the program or choose
**Forget it**. A read-only account is enough.

pyNSV sends `show` commands here too, and nothing else. No page changes a device.

## Who can open it

Only your own machine, and only with the key in the address that `pynsv gui` prints. The key is
new each time. Without it, other programs and other websites in your browser get nothing.

`--host 0.0.0.0` lets other machines connect. Everybody with the address and the key can then see
your network, take snapshots with your login, and put results on a change if ServiceNow is set up. The connection isn't encrypted, so do this only
behind something that adds HTTPS, or on a network you trust.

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

## In a pipeline and elsewhere

The page **Integrations** has the files for GitLab CI, GitHub Actions, Jenkins, cron and an MCP
client and a playbook for [Ansible](ansible.md), filled in with the names in your folder. [In a
pipeline](ci.md) explains the first four. For [ServiceNow](servicenow.md),
[SolarWinds](solarwinds.md), [NetBox and Nautobot](netbox.md) it has the lines for the testbed.
