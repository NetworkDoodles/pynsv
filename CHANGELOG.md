# Changelog

What changed in each release.

## Unreleased

Two models changed shape, so take a new baseline after upgrading. A diff
against a snapshot saved by 0.1.0 names the model that changed, in one line per
device, instead of listing every neighbour.

### Changed

- **`bgp` neighbours hold a prefix count per address family.** One session can
  carry IPv4 and IPv6 routes, and 0.1.0 kept a single `prefixes_received`, which
  was the IPv4 count. Each neighbour now has `address_families`, with a
  `prefixes_received` under `ipv4` and `ipv6` for the families it is configured
  for. In a test, `neighbor.prefixes_received` still works and is the families
  added up. A snapshot stores the families only.
- **BGP neighbours that carry only other address families are listed.** An
  EVPN overlay session, or a VPNv4 session between two PE routers, was left out
  on IOS-XE, NX-OS and EOS. It is now listed with its state, `admin_up` and no
  address families. On EOS that takes one more command,
  `show bgp neighbors vrf all | json`.
- **A BGP session that is down in both snapshots is no longer a change.** A
  session that is down moves between `idle`, `connect` and `active` by itself,
  and every move used to be listed. `pynsv diff` now lists a session that went
  down or came up, and `--include-volatile` lists the moves between the down
  states as well.
- **`ospfv3` keys now carry the address family.** OSPFv3 runs once per address
  family, so a router that carries IPv4 and IPv6 is a neighbour twice on the
  same interface. Each neighbour has an `address_family` (`ipv4` or `ipv6`) and
  is keyed `vrf|address_family|neighbor_id|interface`.

### Added

- `bgp` neighbours have `admin_up`, which is `False` when the neighbour is shut
  down in the config. A test can now tell a session that is down on purpose
  from one that failed.
- A BGP address family that only one end has configured is listed with no count
  while the session is `established`, on IOS-XE, EOS and NX-OS.
- Snapshots record the version of each model they hold, and `pynsv diff` reports
  a model that changed between two snapshots as one line per device.
- OSPFv3 neighbours in the IPv4 address family, on IOS-XE, EOS and Junos. NX-OS
  runs OSPFv3 for IPv6 only.
- IOS-XE: IPv6 routes in every VRF, not only the default table.
- Collectors can name several fallback commands, tried in order, several extra
  commands, and a command to repeat for each VRF. `pynsv parse` takes
  `--context` once for each extra command.

### Fixed

- NX-OS: a BGP neighbour shut down in the config stopped BGP from being read on
  that device, with `unknown BGP state 'Shut (Admin)'`.
- IOS-XE and EOS: a BGP session that is up without one of its address families
  (`(NoNeg)`, `NotNegotiated`) stopped BGP from being read on that device when
  that family was the first one listed for the neighbour.
- IOS-XE: OSPFv3 neighbours in a VRF were not read. `show ospfv3 neighbor` lists
  the default VRF only, so pyNSV now asks for `show ospfv3 vrf * neighbor` and
  falls back to the older commands on images that don't know it.
- A recording made by an earlier version still replays after a collector
  changes its command: the replay uses the command the recording holds.

## 0.1.0 - 2026-12-24

First release: interfaces, BGP, OSPF, OSPFv3, routes and LLDP on Cisco IOS-XE,
Cisco NX-OS, Arista EOS and Juniper Junos, with snapshots, diffs, a pytest
plugin, record and replay, and an adapter for Genie parsers.
