# Changelog

What changed in each release.

## Unreleased

### Changed

- **`ospfv3` keys now carry the address family.** OSPFv3 runs once per address
  family, so a router that carries IPv4 and IPv6 is a neighbour twice on the
  same interface. Each neighbour has an `address_family` (`ipv4` or `ipv6`) and
  is keyed `vrf|address_family|neighbor_id|interface`. Compared with a snapshot
  saved by 0.1.0, every OSPFv3 neighbour shows as removed and added once, so
  take a new baseline after upgrading.

### Added

- OSPFv3 neighbours in the IPv4 address family, on IOS-XE, EOS and Junos. NX-OS
  runs OSPFv3 for IPv6 only.
- IOS-XE: IPv6 routes in every VRF, not only the default table.
- Collectors can name several fallback commands, tried in order, and a command
  to repeat for each VRF.

### Fixed

- IOS-XE: OSPFv3 neighbours in a VRF were not read. `show ospfv3 neighbor` lists
  the default VRF only, so pyNSV now asks for `show ospfv3 vrf * neighbor` and
  falls back to the older commands on images that don't know it.
- A recording made by an earlier version still replays after a collector
  changes its command: the replay uses the command the recording holds.

## 0.1.0 - 2026-12-24

First release: interfaces, BGP, OSPF, OSPFv3, routes and LLDP on Cisco IOS-XE,
Cisco NX-OS, Arista EOS and Juniper Junos, with snapshots, diffs, a pytest
plugin, record and replay, and an adapter for Genie parsers.
