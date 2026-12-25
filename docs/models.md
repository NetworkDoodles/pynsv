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
| `in_errors`, `out_errors` | Counters. Volatile: left out of a diff unless asked for |

Junos units (`ge-0/0/0.0`) are interfaces in their own right, because addresses
live on them. They carry the parent's admin and oper state.

## bgp

Keyed `vrf|address`. IPv4 and IPv6 unicast sessions.

| Field | Meaning |
|---|---|
| `vrf` | `default` for the global table |
| `remote_as` | 4-byte AS numbers as a plain integer |
| `state` | `idle`, `connect`, `active`, `opensent`, `openconfirm`, `established` |
| `prefixes_received` | `None` unless the session is established |

An administratively shut neighbour is `idle`; the model doesn't yet say why.

## ospf

Keyed `vrf|neighbor_id|interface`.

| Field | Meaning |
|---|---|
| `state` | `down`, `attempt`, `init`, `2way`, `exstart`, `exchange`, `loading`, `full` |
| `role` | The neighbour's role: `dr`, `bdr`, `drother`, or `None` on point-to-point links |
| `area` | Dotted form. `None` where the neighbour command doesn't print it |

Only EOS fills in `area` today. Junos doesn't report `role` in this command.

## ospfv3

Keyed `vrf|address_family|neighbor_id|interface`. OSPFv3 runs once per address
family, so a router that carries both IPv4 and IPv6 is two neighbours on the
same interface.

| Field | Notes |
|---|---|
| `address_family` | `ipv6` or `ipv4`. NX-OS runs OSPFv3 for IPv6 only |
| `state` | Same values as `ospf` |
| `role` | The neighbour's role. EOS has no role column, so it is worked out from the segment's DR and BDR |
| `area` | Reported by EOS only |
| `address` | The neighbour's link-local address, in both families. NX-OS and Junos report it; IOS-XE and EOS don't |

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

## Known limits

- `ospfv3` covers the unicast address families. Junos multicast realms are not
  read.
- A BGP neighbour has one `prefixes_received`. For a neighbour that carries both
  IPv4 and IPv6 routes it is the IPv4 count.
