# Models

Each feature has one model, in `src/pynsv/models/`. A collector's only job is
to fill it in. Unknown fields are an error, and anything a device doesn't report
is `None`, never a guessed default.

`pynsv parse --platform <p> --feature <f> <file>` prints the model for saved
output. `MODELS["bgp"].model_json_schema()` gives the JSON Schema.

## interfaces

Keyed by interface name, as the platform writes it in its config.

| Field | Meaning |
|---|---|
| `admin_up` | Not shut down by configuration |
| `oper_up` | Line protocol is up |
| `description` | Configured description, or `None` |
| `mtu` | In bytes, as the platform reports it (platforms count headers differently) |
| `speed_mbps` | Operating speed. `None` on virtual interfaces and unresolved auto-speed |
| `mac_address` | `aa:bb:cc:dd:ee:ff` |
| `ipv4` | `address/length`, primary first |
| `ipv6` | `address/length`, with the link-local address. `None` where pyNSV doesn't read it, on IOS-XE and NX-OS. From 0.5.0 |
| `in_errors`, `out_errors` | Error counters. `None` when the device gives none, or a number too high to be a count (2^53 or more). A diff always lists one that went up, marked `^`. One that stayed or fell is left out unless asked for |

Junos units (`ge-0/0/0.0`) are interfaces in their own right, because addresses
live on them. They carry the parent's admin and oper state.

## bgp

Keyed `vrf|address`. One entry per neighbour, whichever address families its
session carries.

| Field | Meaning |
|---|---|
| `vrf` | `default` for the global table |
| `remote_as` | 4-byte AS numbers as a plain integer |
| `state` | `idle`, `connect`, `active`, `opensent`, `openconfirm`, `established` |
| `admin_up` | `False` when the neighbour is shut down in the config. Its state is then `idle` |
| `address_families` | The unicast families the neighbour is configured for, `ipv4` and `ipv6`, each with its own `prefixes_received`. Empty for a neighbour that carries only other families |

A session that is down moves between `idle`, `connect` and `active` by itself,
so a diff takes every state but `established` as one. It lists a session that
went down or came up, and not one that was down before and still is.
`--include-volatile` lists those moves as well.

A family's `prefixes_received` is `None` while the session is down. It is also
`None` when the session came up without that family because only one end has it
configured: the neighbour is `established` and that family has no count.

```json
"default|10.1.0.2": {
  "vrf": "default",
  "address": "10.1.0.2",
  "remote_as": 65002,
  "state": "established",
  "admin_up": true,
  "address_families": {
    "ipv4": {"prefixes_received": 3},
    "ipv6": {"prefixes_received": 5}
  }
}
```

In a test, `neighbor.prefixes_received` is every family added up, or `None`
when no family has a count. It is worked out from `address_families` and is not
stored in a snapshot.

## ospf

Keyed `vrf|neighbor_id|interface`.

| Field | Meaning |
|---|---|
| `state` | `down`, `attempt`, `init`, `2way`, `exstart`, `exchange`, `loading`, `full` |
| `role` | The neighbour's role: `dr`, `bdr`, `drother`, or `None` on point-to-point links |
| `area` | Dotted form, whichever way the device prints it: `51` reads as `0.0.0.51` |

The area and the role come from the detail form of the neighbour command.
IOS-XE's table has the role, so only the area is taken from `show ip ospf
neighbor detail`. NX-OS and Junos are read from the detail form alone. It has
no role column and names the segment's DR and BDR, so the role there is worked
out from those: the neighbour is the DR if the DR's address is its own.

A device that doesn't know the detail form is read from the short one, and so
is a recording made before pyNSV asked for it. Those have no area, and on
Junos no role.

## ospfv3

Keyed `vrf|address_family|neighbor_id|interface`. OSPFv3 runs once per address
family, so a router that carries both IPv4 and IPv6 is two neighbours on the
same interface.

| Field | Notes |
|---|---|
| `address_family` | `ipv6` or `ipv4`. NX-OS runs OSPFv3 for IPv6 only |
| `state` | Same values as `ospf` |
| `role` | The neighbour's role. IOS-XE prints it. On the other three it is worked out from the segment's DR and BDR |
| `area` | Dotted form, as in `ospf` |
| `address` | The neighbour's link-local address, in both families. EOS doesn't report it |

As with `ospf`, the area comes from the detail form of the command, and on
IOS-XE so does the address. The short form reads without them.

## routes

Keyed `vrf|prefix`. The active route for each prefix, IPv4 and IPv6.

| Field | Meaning |
|---|---|
| `protocol` | `connected`, `local`, `static`, `bgp`, `ospf`, `isis`, `eigrp`, `rip`, `other` |
| `next_hops` | Sorted, so ECMP order never shows as a change |
| `preference` | Administrative distance. Platforms use different defaults; it is not comparable across vendors |
| `metric` | As reported |

For a device's own subnets (`connected`, `local`) the next hop has an interface
and no address, and preference and metric are 0, on every platform. NX-OS
reports its own address as the next hop and IOS-XE prints no distance; both are
normalized.

## lldp

Keyed `local_interface|remote_chassis_id`, or the system name when there is no
chassis id.

| Field | Meaning |
|---|---|
| `remote_chassis_id` | Normalized MAC when it is one, otherwise as sent |
| `remote_port_id` | As the neighbour sent it; not expanded, because it is another platform's name |
| `management_address` | First advertised address |

## More tables

These are read when you ask for them, and when a check is about them:

```bash
pynsv learn --testbed testbed.yaml --also vlans,port_channels,spanning_tree -o before.json
```

They are left out otherwise, because not every device has them and each one is
another command. A platform that doesn't have one says "not supported":

| Table | IOS-XE | IOS-XR | NX-OS | EOS | Junos |
|---|---|---|---|---|---|
| `vlans`, `spanning_tree` | yes | no | yes | yes | not yet |
| `port_channels`, `arp`, `gateways`, `isis` | yes | yes | yes | yes | not yet |
| `vxlan` | not yet | no | not yet | yes | not yet |
| `health` | yes | yes | yes | yes | not yet |

### vlans

Keyed by the VLAN's number.

| Field | Meaning |
|---|---|
| `vlan_id`, `name` | Number and name |
| `active` | `False` when it is suspended or shut down |

VLANs 1002 to 1005, which IOS-XE lists as unsupported on every switch, are left out.

### port_channels

Keyed by interface name.

| Field | Meaning |
|---|---|
| `protocol` | `lacp`, `pagp` or `static`. `None` when it has no ports to go by |
| `bundled` | The ports that carry traffic for it |
| `unbundled` | The ports configured in it that don't: down, suspended or on standby |

### spanning_tree

Keyed `instance|interface`, for example `VLAN10|Ethernet1` or `MST0|Ethernet1`.

| Field | Meaning |
|---|---|
| `role` | `root`, `designated`, `alternate`, `backup`, `master` or `disabled` |
| `state` | `forwarding`, `blocking`, `learning`, `listening`, `disabled` or `broken` |

A port that is down is in no instance, so it has no row.

### arp

Keyed `vrf|address|interface`. The IPv4 addresses of other devices, with
`mac_address`. A device's own addresses and requests that nobody answered are left out.
Entries come and go on a healthy network, so a diff of this table is long. It is more
use in a check, or to look something up.

### gateways

HSRP and VRRP groups, keyed `interface|protocol|group|address_family`.

| Field | Meaning |
|---|---|
| `virtual_address` | The address the group stands for |
| `state` | `active`, `standby`, `listen` or `down`. A VRRP master is `active` and a backup is `standby` |
| `priority` | The one in use, after tracking has taken off its share |

### isis

Keyed `vrf|neighbor|interface|level`.

| Field | Meaning |
|---|---|
| `neighbor` | Its hostname, or its system ID where the device doesn't know that |
| `level` | `1`, `2`, or `1-2` for one session that serves both, on a point-to-point link |
| `state` | `up`, `init` or `down` |

### vxlan

Keyed by the VNI.

| Field | Meaning |
|---|---|
| `vni` | The segment's number |
| `vlan` | The VLAN it carries, for a layer 2 one |
| `vrf` | The VRF it routes for, for a layer 3 one |
| `remote_vteps` | The switches it floods to, from the config or learned by EVPN |

A switch that drops out of the fabric leaves `remote_vteps` on the others, so a diff names it.

### health

CPU, memory, temperature, fans and power supplies, keyed `kind|name`.

| Field | Meaning |
|---|---|
| `kind` | `cpu`, `memory`, `temperature`, `fan` or `power` |
| `name` | What the device calls it, such as `1A` for a power supply |
| `state` | `ok`, `warning`, `critical`, or `unknown` for a word pyNSV doesn't know. `None` where the device gives a number only |
| `percent` | How much of a CPU or of memory is in use |
| `celsius` | The temperature |

A diff lists a state that changed, and leaves the numbers out unless asked for. A power supply
without input power is `critical`, and an empty slot has no row. In a check, `every: {state: ok}`
passes over the readings that have no state.
[Known limits](platforms.md#known-limits) says which platforms give which kinds.

## Known limits

- `ospfv3` covers the unicast address families. Junos multicast realms are not
  read.
- `bgp` counts the IPv4 and IPv6 unicast families. A neighbour that carries
  only other families, such as an EVPN overlay session or a VPNv4 session
  between two PE routers, is listed with its state and no address families.

## Model versions

Each model has a version number, and a snapshot records the version of every
model it holds. The number goes up when what a model stores changes: a key
gains a part, a field moves or is renamed, or a field a platform used to leave
empty is filled in. When two snapshots hold different
versions of a model, `pynsv diff` lists it as not compared, once per device,
instead of listing every row as changed. None of that would be a change on the
network:

```
Not compared:
leaf1  bgp: the bgp model was version 1 before and is version 2 after: take a new baseline
```

Take a new baseline with the version you are running and compare against that.
`bgp`, `ospf` and `ospfv3` are at version 2; the other models are at version 1.

A new field on its own doesn't raise the number. `ipv6` in `interfaces` came with 0.5.0, and
a diff with an older snapshot leaves it out.
