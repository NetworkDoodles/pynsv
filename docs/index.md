# pyNSV

Network State Verification for Python. pyNSV logs in to devices from several
vendors, reads their state with `show` commands, turns it into the same model on
every platform, and lets you snapshot it, diff it, and check it, with a list of
checks in YAML or from pytest.

It is open source all the way down: no compiled core, and every parser is a
short function you can read and fix.

pyNSV only reads. It refuses to send anything that isn't a single `show`
command, and it never enters config mode.

## Install

```bash
pip install pynsv
```

[Getting started](getting-started.md) covers the extras for SSH, Genie parsers
and the MCP server.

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
and IOS-XR and ASA text by pyNSV itself. The others use the device's own JSON.

## Where to go next

- [Getting started](getting-started.md): try it on recorded output, then on your own devices.
- [In a browser](gui.md): the same as pages, with a demo network to look around in.
- [Checks in YAML](checks.md): what must be true on your network, without Python.
- [Writing tests](writing-tests.md): the pytest fixtures and options.
- [In a pipeline](ci.md): one command, its reports, a GitLab component and a GitHub Action.
- [From NetBox or Nautobot](netbox.md): the devices of a testbed, without a second list.
- [Results in NetBox or Nautobot](results-in-netbox.md): what pyNSV found, on the page of a device.
- [From SolarWinds](solarwinds.md): its nodes as the devices of a testbed.
- [From SuzieQ](suzieq.md): the devices it polls.
- [From Infrahub](infrahub.md): its devices, from any branch.
- [ServiceNow](servicenow.md): the results of a check on a change, and devices from the CMDB.
- [With Ansible](ansible.md): a look at the network before and after a change, in a playbook.
- [Arista's own tests](anta.md): the ANTA catalogue, over pyNSV's login and in its reports.
- [Paths](paths.md): which way packets go, and what a change did to every path.
- [Firewalls](firewalls.md): what an ASA or FTD config lets through, and what a change does.
- [Models](models.md): every field of every feature.
- [Platforms](platforms.md): what each platform was tested on and what it can't report.
- [Genie parsers](genie.md): several thousand more show commands, without pyATS.
- [MCP server](mcp.md): the same reads, snapshots and diffs for an MCP client.
- [Adding a collector](adding-a-collector.md): a new platform or feature.

## What it doesn't do yet

- Push configuration, reload devices or load images.
- Handle dual-supervisor or stacked devices specially.
- gNMI, NETCONF or REST transports.

## Source and licence

The code is at [gitlab.com/networkdoodles/pynsv](https://gitlab.com/networkdoodles/pynsv),
under Apache-2.0. Issues and merge requests go there; see
[CONTRIBUTING](https://gitlab.com/networkdoodles/pynsv/-/blob/main/CONTRIBUTING.md).

What changed in each release is in the
[changelog](https://gitlab.com/networkdoodles/pynsv/-/blob/main/CHANGELOG.md).
