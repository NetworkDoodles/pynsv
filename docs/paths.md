# Paths

pyNSV follows packets through a snapshot, by the routing table each device really
had. It tells you:

- which ways a packet can take, and where each one ends;
- what a change did to every path in the network;
- which packets go round in a loop, or get to a device that has no route for them.

It works on snapshots you saved. It needs no login and no server, and it sends
nothing to a device. This page needs pyNSV 0.5.0 or newer.

The examples below use the two made-up snapshots in
[`examples/paths`](https://gitlab.com/networkdoodles/pynsv/-/tree/main/examples/paths):
two leaf switches, two spines and an edge router, before and after somebody shut down
the port from spine2 to leaf2.

## One packet

```bash
pynsv trace after.json leaf1 10.0.20.5
```

```text
10.0.20.5 from leaf1 goes round in a loop on some of its ways

  leaf1   0.0.0.0/0 bgp           to spine1 (10.0.254.4 on Ethernet49)
                                  to spine2 (10.0.254.8 on Ethernet50)
  spine1  10.0.20.0/24 bgp        to leaf2 (10.0.254.7 on Ethernet3)
  spine2  0.0.0.0/0 static        to edge1 (10.0.254.2 on Ethernet1)
  leaf2   10.0.20.0/24 connected  directly connected on Vlan20
  edge1   10.0.0.0/16 static      to spine1 (10.0.254.1 on GigabitEthernet0/0/1)
                                  to spine2 (10.0.254.3 on GigabitEthernet0/0/2)
```

Each device on the way has a line: the route it goes by, and where that sends the
packet. A second line under it is an equal-cost way.

leaf1 uses both spines. spine1 has the network and sends the packet to leaf2. spine2 has
lost its route to leaf2 and goes by its default route to edge1, and edge1 sends
10.0.0.0/16 back to the spines.

A traceroute shows the way one packet took, which can be the good one. This shows
all of them.

- **The start** is a device in the snapshot. `--vrf RED` starts in one of its VRFs.
- **The destination** is any IPv4 or IPv6 address. It doesn't have to be a device's.

## What a change did

```bash
pynsv paths before.json after.json
```

```text
before.json to after.json: 27 destinations from 5 devices, 46 paths changed

No longer arrives (29 paths)
  round and round between edge1 and spine2, on some of its ways
    10.0.20.0/24, 10.0.21.0/24, 10.0.254.6/32 (spine1), 10.0.254.7/32 (leaf2) and 10.0.255.22/32 (leaf2) from edge1, leaf1 and spine2
      10.0.20.2 before: edge1 > spine1 or spine2 > leaf2, directly connected on Vlan20
      10.0.20.2 now:    edge1 > spine1 or spine2 > leaf2 or edge1 again, at leaf2, directly connected on Vlan20
  round and round between edge1, spine1 and spine2
    10.0.254.10/32 (spine2) from edge1, leaf1, leaf2 and spine1
    10.0.254.11/32 (leaf2) from edge1, leaf1, spine1 and spine2
      10.0.254.10 before: edge1 > spine1 or spine2 > leaf2 > spine2
      10.0.254.10 now:    edge1 > spine1 or spine2 > edge1 again

Has fewer ways (17 paths)
  1 way instead of 2
    0.0.0.0/0 (everything else), 10.0.10.0/24, 10.0.254.0/32 (edge1), 10.0.254.1/32 (spine1), 10.0.254.2/32 (edge1), 10.0.254.3/32 (spine2) and 9 more from leaf2
      1.0.0.0 before: leaf2 > spine1 or spine2 > edge1, to 203.0.113.1 on GigabitEthernet0/0/0
      1.0.0.0 now:    leaf2 > spine1 > edge1, to 203.0.113.1 on GigabitEthernet0/0/0
```

A path is from one device to one destination. For this change, `pynsv diff` lists 13 things
on leaf2 and the spines, and nothing on leaf1 and edge1. Their own routes are the same as
before, and part of what they send to leaf2 now goes round.

Every address is covered, not only the ones a device has. Addresses that no routing table
tells apart all go the same way, so one packet stands for each group of them. Under each
finding is one of its paths, before and now.

Two snapshots of 128 devices, with 174,000 routes in each, take about 11 seconds on a
laptop.

| It says | What happened |
|---|---|
| No longer arrives | It is dropped, goes round, or gets to a device that can't send it on. "On some of its ways" means that others still work. |
| Ends somewhere else | It arrives, at another device or by another way out. |
| Has fewer ways | It arrives where it did, and some of the equal-cost ways are gone. |
| Goes another way to the same place | The same number of ways, over other devices or links. |
| Has more ways | There are equal-cost ways that weren't there. |
| Arrives now, and didn't | The change repaired it. |
| Still doesn't arrive, but ends somewhere else | It was lost before, and is lost in another place now. |
| Can't be told | One of the two snapshots doesn't say. |

## What is wrong now

With one snapshot, the same command lists what is wrong in it:

```bash
pynsv paths before.json
```

```text
before.json: 27 destinations from 5 devices, 1 fault

Goes round in a loop
  round and round between edge1, spine1 and spine2
    10.0.0.0/16 (the rest of it) from edge1, leaf1, leaf2, spine1 and spine2
```

This loop was there before the change. edge1 sends all of 10.0.0.0/16 to the spines. For an
address that neither leaf has, the spines go by their default route, which leads back to
edge1. A discard route for 10.0.0.0/16 on both spines ends it.

It looks for loops, for packets sent to a device that has no route for them, and for next
hops that can't be reached: the device has no route to them, or their port is down. A packet
that ends at a discard route isn't listed. That is what the route is for.

## In a pipeline

A [check](checks.md#where-packets-go) says where packets must go, and `pynsv check` tests
that on the devices or on a snapshot:

```yaml
checks:
  - name: Users on leaf1 reach the servers, over both spines
    devices: leaf1
    paths:
      10.0.20.5: {arrives: leaf2, ways: 2}
```

## What to save

`pynsv learn` without `--features` saves all of it:

```bash
pynsv learn --testbed testbed.yaml -o before.json
```

| Feature | What it is for |
|---|---|
| `routes` | The paths. A device without them ends a path as "its routes aren't known". |
| `interfaces` | Which device has the address of a next hop. |
| `lldp`, `ospf`, `ospfv3` | Which device it is if two have the same address. |

If every device answered, a next hop that none of them has is taken to be outside: the
packet "leaves the snapshot" there. The more devices are in it, the further a path can be
followed.

Snapshots that an older release saved work too. The IPv6 addresses of an interface are only
in those from 0.5.0 on, so in an older one some IPv6 paths can't be followed.

## For a script

| Exit code | `pynsv trace` | `pynsv paths` with one | `pynsv paths` with two |
|---|---|---|---|
| 0 | It arrives, or leaves the snapshot | Nothing is wrong | Every path is the same |
| 1 | It is lost on at least one way | Something is wrong | A path changed |
| 2 | It can't be told | Nothing wrong that can be seen, and not every path can be followed | No change that can be seen, and not every path can be compared |

A mistake on the command line, or a file that can't be read, also ends with 2.
`--json` prints everything. The text leaves out the end of a long list.

## When it can't tell

pyNSV doesn't guess which device has a next hop. If the snapshot doesn't settle it, the
answer is "which may be r2", and the path ends there. That happens when:

- two devices have the address, or one has it on another network, and neither LLDP nor
  OSPF says which device is on that port;
- a device didn't answer when the snapshot was taken. A next hop that no other device has
  could be one of its addresses;
- a device is on the network, and the snapshot doesn't have its address there. For IPv6
  that can be a link-local address somebody set by hand on IOS-XE or NX-OS, because
  pyNSV doesn't read those.

## What it doesn't know

- **Routes only.** It doesn't look at access lists, policy-based routing or NAT.
  [Firewalls](firewalls.md) has the rules of an ASA or FTD.
- **No what-if.** It doesn't work out what the routing protocols would do if a link failed.
  Take the link down in a lab and compare the two snapshots.
- **VPNs.** A packet that goes into MPLS, VXLAN or another VRF ends as "into a VPN or
  another VRF".
- **HSRP and VRRP.** pyNSV doesn't read the address that two routers share, so a route to it
  looks like a way out.
- **Hosts.** "directly connected" says that the packet gets to the network. Nobody has
  to be there.
