# Checks in YAML

A file of checks says what must be true on your network, and `pynsv check` holds
the devices against it. It takes no Python. This page needs pyNSV 0.5.0 or newer.

```yaml
checks:
  - name: leaf1 gets its routes from spine1
    devices: leaf1
    bgp:
      10.0.12.2: {state: established, prefixes_received: {at_least: 10}}

  - name: The uplink of leaf1 is up and goes to spine1
    devices: leaf1
    interfaces:
      Ethernet1: {oper_up: true, mtu: {at_least: 9000}}
    lldp:
      Ethernet1: {remote_system_name: spine1*}

  - name: Every OSPF neighbour is up
    ospf:
      every: {state: [full, 2way]}

  - name: Every device has a default route
    routes:
      0.0.0.0/0: {next_hops: 192.0.2.1}
```

```bash
pynsv check --checks checks.yaml --testbed testbed.yaml
```

After somebody took down that uplink, it prints this and exits with 1:

```
failed  leaf1 gets its routes from spine1
    leaf1  BGP neighbour 10.0.12.2: state is idle, not established
    leaf1  BGP neighbour 10.0.12.2: prefixes_received is none, not at least 10
failed  The uplink of leaf1 is up and goes to spine1
    leaf1  interface Ethernet1: oper_up is false, not true
passed  Every OSPF neighbour is up
passed  Every device has a default route

2 of 4 checks failed.
```

pyNSV asks a device only for what its own checks are about, and leaves the others
alone. A check on [where packets go](#where-packets-go) needs all of them.

That is the recorded example in the repository. To run it without a network, from
a clone:

```bash
cd examples/prepost
uv run pynsv check --checks checks.yaml --testbed testbed.yaml --replay recordings/after
```

## What goes in a check

| Key | What it is |
|---|---|
| `name` | What the reports call it. Each check has its own. |
| `devices` | The devices it is for: a name, a pattern such as `leaf*`, or a list of either. `{not: leaf*}` is every device but those. Without `devices`, it is for all of them. |
| `platform` | Only the devices of this platform: `iosxe`, `iosxr`, `nxos`, `asa`, `eos` or `junos`. |
| `interfaces`, `bgp`, `ospf`, `ospfv3`, `routes`, `lldp` | What must be true of that table. A check can have more than one. |
| `vlans`, `port_channels`, `spanning_tree`, `arp`, `gateways`, `isis`, `vxlan`, `health` | The same, for a table that is read only when a check is about it. [More tables](models.md#more-tables) says which platforms have them. |
| `paths` | Where a packet from that device must go. |
| `anta` | A catalog of [Arista's own tests](anta.md), for the Arista devices among them. |
| `firewall`, `flows` | What the saved config of a firewall must allow and block. |

## What to say about a table

```yaml
checks:
  - name: Every BGP session is up, except the ones shut down on purpose
    bgp:
      where: {admin_up: true}
      every: {state: established}

  - name: Each leaf has two uplinks
    devices: leaf*
    interfaces:
      where: {description: "uplink*"}
      count: 2
      every: {oper_up: true, mtu: 9214}

  - name: The edge has two ways out, and no route to the lab
    devices: edge1
    routes:
      0.0.0.0/0: {protocol: bgp, next_hops: {at_least: 2}}
      198.51.100.0/24: absent
```

| Key | What it says |
|---|---|
| `every` | What each row must be. |
| `count` | How many rows there must be. |
| the name of a row | What that row must be. `present` if it only has to be there, `absent` if it must not. |
| `where` | Narrows the table. All the rest in the block is then about the rows that fit. |

[Models](models.md) lists the fields of each table. These are the names of the rows:

| Table | A row goes by |
|---|---|
| `interfaces` | The interface. `Et1` and `Ethernet1` are the same one. |
| `bgp` | The neighbour's address. |
| `ospf`, `ospfv3` | The neighbour's router ID, or the interface it is on. |
| `routes` | The prefix. |
| `lldp` | The local interface. |
| `vlans` | The number. |
| `port_channels` | The interface. |
| `spanning_tree` | The interface. For one VLAN, add `where: {instance: VLAN10}`. |
| `arp` | The address. |
| `gateways` | The virtual address, or the interface. |
| `isis` | The neighbour's name. |
| `vxlan` | The VNI. |
| `health` | What the device calls the part, such as `1A` for a power supply. |
| `failover` | `primary` or `secondary`. |
| `vpn` | The address of the peer, or the network at the other end. |

A name can be a pattern too: `"Vlan*"`. It is then about every row that fits, and
there has to be one.

**Nothing to look at fails.** "Every session is up" is no good news where there are no
sessions, and a `where` that fits nothing often has a slip in it. Where none is fine as
well, say so:

```yaml
checks:
  - name: Any OSPF neighbours there are, are up
    ospf:
      count: {at_least: 0}
      every: {state: [full, 2way]}
```

**A name is looked up in the default VRF.** `every` and `count` go through all of them.
To look elsewhere, name the VRF, or write `"*"` for any:

```yaml
checks:
  - name: The guest network can't reach the servers
    routes:
      where: {vrf: guest}
      10.20.0.0/16: absent
```

## Where packets go

A table is what one device says. `paths` is about all of them together: what becomes of
a packet that the device sends to an address.

```yaml
checks:
  - name: Users on leaf1 reach the servers, over both spines
    devices: leaf1
    paths:
      10.0.20.5: {arrives: leaf2, ways: 2}

  - name: Each leaf has two ways to the internet
    devices: leaf*
    paths:
      198.51.100.7: {leaves: edge1, ways: 2}

  - name: Traffic between the leaves stays off the edge router
    devices: leaf*
    paths:
      10.0.10.5: {over: {not: edge1}}
      10.0.20.5: {over: {not: edge1}}
```

```bash
pynsv check --checks checks.yaml --snapshot after.json
```

The files are in
[`examples/paths`](https://gitlab.com/networkdoodles/pynsv/-/tree/main/examples/paths).
After somebody shut down the port from spine2 to leaf2, it prints:

```text
failed  Users on leaf1 reach the servers, over both spines
    leaf1  path to 10.0.20.5: goes round and round between edge1 and spine2, on some of its ways
failed  Each leaf has two ways to the internet (1 of 2 devices)
    leaf2  path to 198.51.100.7: has 1 way, not 2
failed  Traffic between the leaves stays off the edge router (1 of 2 devices)
    leaf1  path to 10.0.20.5: goes round and round between edge1 and spine2, on some of its ways
    leaf1  path to 10.0.20.5: goes over edge1, and must not

3 of 3 checks failed.
```

| You write | It means |
|---|---|
| `arrives` | It gets to the device that has the address, or to one that is on that network. |
| `leaves` | It leaves the network: the next hop is no device in the testbed, or is in a VPN. |
| `lost` | It gets nowhere: there is no route, a device drops it, or it goes round in a loop. |
| `{arrives: leaf2}`, `{leaves: edge*}` | The same, and at that device. |
| `{ways: 2}` | There are this many equal-cost ways. |
| `{over: [spine1, spine2]}` | These are the devices in between. The first and the last don't count. |
| `{over: {includes: fw1}}` | Every way goes over this one. |
| `{over: {not: edge1}}` | No way goes over this one. |
| `{over: none}` | There is no device in between. |

- **Every equal-cost way counts.** If one of two ways doesn't arrive, the check fails.
- **With only `ways` or `over`**, the packet has to arrive or leave, whichever it is.
- **It starts in the default VRF.** `where: {vrf: guest}` starts in another one.
- **It reads every device**, also those the check isn't for, because the packet can go
  over any of them. If one doesn't answer and the packet may go there, the result is
  "not checked". A baseline helps with that: it still knows which addresses the device had.

The page about [paths](paths.md) says how it finds the way, and what it doesn't look at.
Access lists are one of those.

## What a firewall lets through

```yaml
checks:
  - name: The edge lets the website in, and little else
    firewall: edge.cfg
    flows:
      allowed:
        - 203.0.113.50 to 198.51.100.10 tcp/443
      blocked:
        - 203.0.113.50 to 198.51.100.10 tcp/22
        - {from: 10.0.10.20, to: 10.0.0.20, service: tcp/445, interface: guest}
```

`firewall` is the saved config of a Cisco ASA or FTD, and its place is given from the
file of checks. Each connection is one line, or has the keys `from`, `to`, `service`,
`interface` (the one it arrives on) and `source_port`. The page about
[firewalls](firewalls.md) says what to save and how the answer is worked out.

This reads a file and no device, so it needs no testbed:

```bash
pynsv check --checks firewall.yaml
```

```text
failed  Backups stay closed
    edge  10.0.5.10 to 10.0.0.30 tcp/445: allowed, not blocked: DMZ_IN line 3: permit tcp any object BACKUP
```

With the configs in Git, that tells you what a change of rules does before it gets to
the firewall. In a file with other checks as well, `--testbed` or `--snapshot` is for
those.

A connection the config can't settle is "not checked", with the reason. On an FTD that is
every connection that gets to a `permit`, because Snort decides there. A check on a config
has no `devices` and no tables: make those checks of their own.

## What a value can be

| You write | It means |
|---|---|
| `established` | Exactly this. |
| `"uplink*"` | Text, where `*` stands for anything. Text that starts with a `*` needs the quotes. |
| `[full, 2way]` | One of these. |
| `none` | No value: no description, no address. |
| `{not: idle}` | Anything else. `{not: [idle, active]}` rules out both. |
| `{at_least: 2}`, `{at_most: 4}` | A number in that range. They can go together. |

A route has several `next_hops`, an interface can have several addresses in `ipv4`
and `ipv6`, a port-channel has its `bundled` and `unbundled`
ports, and a BGP session has its `address_families`. For those:

| You write | It means |
|---|---|
| `[10.0.0.1, 10.0.0.2]` | These and no others, in any order. |
| `2`, or `{at_least: 2}` | This many. |
| `{includes: 10.0.0.1}` | This one, whatever else there is. |
| `{not: 10.0.0.9}` | Not this one, whatever else there is. |

- A next hop is an address, an interface, or both:
  `{address: 10.0.0.1, interface: Et1}`.
- An address in `ipv4` or `ipv6` can leave out its length.
- An address family has a field of its own:
  `address_families: {ipv4: {prefixes_received: {at_least: 10}}, ipv6: absent}`.
- MAC addresses can be written in any of the usual ways, and an OSPF area as `0` or
  `0.0.0.0`.

## What wasn't read doesn't pass

| Result | When |
|---|---|
| passed | It was read, and it is what the check says. |
| failed | It was read, and it isn't. |
| not checked | The device didn't answer, the table couldn't be read, or the device doesn't have the feature. `pynsv check` exits with 2, unless something failed. |
| skipped | The device doesn't have the feature, and the check is fine with none of it. |

A port the device gives no error counters for, such as a loopback, is left out of
`every: {in_errors: 0}`. Any other number that isn't known fails, whatever it must be:
the prefixes of a session that is down aren't "anything but 0".

A mistake in the file stops the check before any device is read, and every one is
listed with its line:

```
pynsv: 2 mistakes in the checks:
  checks.yaml, line 5: a BGP neighbour has no 'stat'. Did you mean state?
  checks.yaml, line 9: 10.0.0.1/24 is an address in 10.0.0.0/24, not a prefix
```

So does a name under `devices` that isn't in the testbed. That check would never be
made, and nobody would notice.

## With a baseline, or on a snapshot

A baseline says "the same as last time". Checks say "the way it should be". One run
can do both, with one report:

```bash
pynsv check --testbed testbed.yaml --baseline baseline.json --checks checks.yaml \
  --report pynsv.html
```

To make the checks on a snapshot you already have, and log in nowhere:

```bash
pynsv check --checks checks.yaml --snapshot today.snapshot.json
```

`--checks` takes several files, or a folder with `.yaml` files in it. The exit codes
and the kinds of report are on the page about [pipelines](ci.md#exit-codes), where the
GitLab component and the GitHub Action take the file as `checks`.

## Some to start from

```yaml
checks:
  - name: Every port-channel has all of its ports
    port_channels:
      every: {unbundled: 0}

  - name: The first core switch is the gateway for the users
    devices: core1
    gateways:
      10.20.10.254: {state: active}

  - name: No port has errors
    interfaces:
      every: {in_errors: 0, out_errors: 0}

  - name: No port is down that shouldn't be
    interfaces:
      where: {admin_up: true}
      every: {oper_up: true}

  - name: The cables are where the drawing says
    devices: leaf1
    lldp:
      Ethernet49: {remote_system_name: spine1, remote_port_id: Ethernet1}
      Ethernet50: {remote_system_name: spine2, remote_port_id: Ethernet1}

  - name: Each leaf hears from both spines
    devices: leaf*
    bgp: &fabric
      where: {remote_as: 65000}
      count: 2
      every: {state: established, prefixes_received: {at_least: 1}}

  - name: Each spine hears from all eight leaves
    devices: spine*
    bgp:
      <<: *fabric
      where: {remote_as: {at_least: 65001, at_most: 65008}}
      count: 8

  - name: The way to the data centre is balanced over both links
    devices: edge1
    routes:
      10.0.0.0/8: {next_hops: [10.0.12.2, 10.0.13.2]}

  - name: The session to the old provider is gone
    devices: edge*
    bgp:
      192.0.2.10: absent
```

`&fabric` and `<<: *fabric` are plain YAML: the second check starts from the first
one's block and changes two lines of it.

For a rule that needs more than this, such as one that compares two devices, write a
[test](writing-tests.md).
