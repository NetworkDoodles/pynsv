# Firewalls

pyNSV reads the config of a Cisco ASA or FTD and tells you:

- what the firewall does with a connection, and which rule decides;
- which rules can never match;
- what a change of rules lets through or blocks.

It works on text you saved. It needs no login and no server, and it sends nothing
to the firewall. This page needs pyNSV 0.5.0 or newer.

The same is on the page **Firewall** of [`pynsv gui`](gui.md), and in two tools of the
[MCP server](mcp.md).

## What to give it

Save what `show running-config` prints on the ASA, or on the FTD's own command
line. Two more commands help, and their output can go at the end of the same file:

| Command | What it adds |
|---|---|
| `show route` | The networks the firewall learns by OSPF, BGP or EIGRP. A config doesn't show those. |
| `show access-list` | How often each rule was hit. |

For `pynsv rules`, the output of `show access-list` alone is enough.

The examples below use the two made-up configs in
[`examples/firewall`](https://gitlab.com/networkdoodles/pynsv/-/tree/main/examples/firewall).

## One connection

```bash
pynsv flow edge.cfg 203.0.113.50 198.51.100.10 tcp/443
```

```text
allowed: 203.0.113.50 to 198.51.100.10 tcp/443
  OUTSIDE_IN line 2: permit tcp any object WEB object-group WEB_PORTS
  on the way:
    arrives on outside: the default route
    NAT sends it on to 10.0.5.10: object network WEB: nat (dmz,outside) static WEB_PUBLIC
    leaves by dmz: the NAT rule says so
  to ask edge itself: packet-tracer input outside tcp 203.0.113.50 40000 198.51.100.10 443
```

It follows the connection the way the firewall does: the interface it arrives on, NAT,
the route, the access lists or security levels, and NAT again for the replies.

- **The service** is `tcp/443`, `udp/53`, `icmp`, or a protocol such as `gre`.
- **The firewall itself** goes by the name of the interface:
  `pynsv flow edge.cfg 10.0.0.20 inside tcp/22`.
- **`--interface`** names the interface it arrives on, if the routes don't tell.
- **`--source-port`** is for the rare rule that asks for one.
- **`--expect blocked`** makes a blocked connection the good outcome, for a script.

The last line is for asking the firewall the same question. `packet-tracer` takes a
made-up packet through the rules without sending it. pyNSV only prints the
command. An ASA counts the packet as a hit on the rule it matches.

## Rules that never match

```bash
pynsv rules edge.cfg
```

```text
edge (ASA): 10 rules, 2 of them can never match

Never match, so what they say doesn't happen
  DMZ_IN line 4: permit tcp object WEB object BACKUP eq 445
    after DMZ_IN line 2: deny ip any object-group INTERNAL log

Never match, and aren't needed
  GUEST_IN line 4: permit tcp any any eq https
    after GUEST_IN line 3: permit tcp any any object-group WEB_PORTS
```

Several rules can also hide one between them, and then they are all named. With
`show access-list` in the file, the rules without a hit are listed as well.

## What a change does

```bash
pynsv rules edge.cfg edge.new.cfg
```

```text
edge.cfg to edge.new.cfg: 1 change

Now allowed
  DMZ_IN line 3: permit tcp any object BACKUP
    tcp from any IPv4 to 10.0.0.30, arriving on dmz
      before: DMZ_IN line 2: deny ip any object-group INTERNAL log
```

The change was meant to repair the backup rule that never matched. It opens the
backup server to everything in the DMZ, on every TCP port.

The comparison is about connections, not lines. A rule that moved or was split in two
isn't a change if the same connections get through.

It compares the access rules. If something else differs too, such as NAT or the
routes, it says so at the end. `pynsv flow` with the new config shows what that does
to a connection.

## As a check

A file of checks can say what a config must allow and block, without Python and next to the
checks on the rest of the network:

```yaml
checks:
  - name: Backups stay closed
    firewall: edge.cfg
    flows:
      blocked: 10.0.5.10 to 10.0.0.30 tcp/445
```

`pynsv check --checks firewall.yaml` makes it, and writes the same reports as any other
check. [Checks in YAML](checks.md#what-a-firewall-lets-through) has the details.

## In a test

```python
from pathlib import Path

import pytest

from pynsv.firewall import Flow, read_config

EDGE = read_config(Path("edge.cfg").read_text())


@pytest.mark.parametrize("source, destination, service, expected", [
    ("203.0.113.50", "198.51.100.10", "tcp/443", "allowed"),    # the website
    ("203.0.113.50", "198.51.100.10", "tcp/22", "blocked"),
    ("10.0.10.20", "10.0.0.20", "tcp/445", "blocked"),          # guests stay out
])
def test_the_edge(source, destination, service, expected):
    answer = EDGE.decide(Flow(source, destination, service))
    assert answer.verdict == expected, answer.reason
```

The verdict is `allowed`, `blocked` or `unsure`. The answer also has the `rule`
that decides, the `steps` on the way, and what an unsure one `depends_on`.
`never_match` and `changes`, in the same place, are behind the two reports above.

## FTD

An FTD has two parts. The firewall part has the access policy as one access list, and
Snort does the rest. In that list only `deny` and `trust` are final. `permit` means
that Snort decides. It is what the list says for an Allow rule, but also for a block
with reset, an interactive block, Monitor, and sometimes Trust. If a rule goes by
application, URL or user, Snort can also go on to the rules below it.

So for an FTD:

- **A connection that gets to a `permit` is "not sure".** The answer names the rules
  Snort can pick from, by the names they have in the policy, and says what
  happens if it is none of them.
- **A rule behind a `permit` is listed apart** from those that can never match.
- **A comparison lists traffic that goes to another `permit`**, because Snort can do
  something else with that rule.
- **A change of a rule's action, application or URL doesn't show** if it is a
  `permit` before and after.

What the firewall part blocks, or trusts past Snort, gets a plain answer. Zones, NAT
and routes work as they do for an ASA.

`packet-tracer` on the FTD itself goes through Snort as well.

!!! note
    The FTD part follows Cisco's documentation. It hasn't been tried on a config from
    a real FTD yet. If yours isn't read well,
    [open an issue](https://gitlab.com/networkdoodles/pynsv/-/issues).

## What it doesn't know

pyNSV says "not sure" where the config leaves it open, and names what would settle
it. The usual cases:

- a network the firewall learns by a routing protocol, if the file has no
  `show route`, or if it is an IPv6 network;
- a rule with a time range, a DNS name, a user or a security group;
- a VPN user, if the group policies have different filters;
- an interface that gets its address by DHCP.

A line it doesn't understand is listed under "Not understood".

It doesn't look at inspections, connection limits, intrusion rules or policy-based
routing, and it reads one context in routed mode. The access lists it judges are the
ones that filter traffic, on an interface or for VPN users.

## Exit codes

| Code | `pynsv flow` | `pynsv rules` |
|---|---|---|
| 0 | It is allowed, or what `--expect` says. | There is nothing to report. |
| 1 | It is blocked, or not what `--expect` says. | It found something. |
| 2 | The config can't tell, or couldn't be read. | It found nothing, but couldn't judge or compare all of it. |
