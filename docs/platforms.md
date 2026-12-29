# Platforms

What each platform has been run against, and what it can't tell you. Run
`pynsv collectors` for the exact command behind each feature.

## Tested against

| Platform | Devices and images | Notes |
|---|---|---|
| `iosxe` | Catalyst 9300 (17.9), Catalyst 9800 controller (17.12), 2960X (IOS 15.2), IOSv 15.9, IOL 17.18 | Classic IOS works under the same platform name |
| `iosxr` | XRv 9000 7.4 | No hardware router has been tested |
| `nxos` | Nexus 9000v 9.3 | |
| `asa` | ASAv 9.24 | No hardware ASA has been tested, nor one with contexts |
| `eos` | cEOS 4.37 | |
| `junos` | Junos OS Evolved 26.2 (vJunosEvolved), Junos 26.2 (vJunos-router) | SRX and EX have not been tested |

BGP, OSPF and LLDP (which an ASA doesn't speak) were up on all six when the test cases under
`tests/golden/*/*/*live*` were captured. IPv6 routes and IPv6 BGP sessions were
captured on IOSv, IOL, XRv 9000, ASAv, cEOS, Nexus 9000v and Junos OS Evolved. OSPFv3 in both
address families, in the default table and in a VRF, was captured on IOSv, IOL,
cEOS and Junos OS Evolved, and for IPv6 only on XRv 9000 and ASAv. BGP sessions that carry IPv4 and IPv6 together, in
the default table and in a VRF, and a neighbour shut down in the config were
captured on all of these but ASAv, and on Nexus 9000v. A session with an address family
configured on one end only was captured on IOSv, IOL, cEOS and Nexus 9000v, and so were sessions
that carry only EVPN or VPNv4 routes.

The [other tables](models.md#more-tables) but VXLAN were captured on IOL 17.18, cEOS 4.37 and
Nexus 9000v 9.3, with neighbours up and after a link went down. MST on IOS-XE and NX-OS,
IPv6 groups of HSRP and VRRP, and IS-IS in a VRF have not been tested.
IOS-XR's were captured on XRv 9000 7.4, and VXLAN on cEOS 4.37 and on Nexus 9000v
9.3, each with an EVPN fabric of two switches.

Health was captured on a Catalyst 9300 (17.9), a Catalyst 9800-CL (17.12), a 2960X (IOS 15.2),
XRv 9000, cEOS, Nexus 9000v and ASAv.

Failover was captured on a pair of ASAv: healthy, after a switch to the other unit, with one unit
gone, and off. VPN was captured with IKEv2 on a tunnel interface and with IKEv1 and a crypto map.

## Known limits

**Health**

- Fans, temperature and power supplies are read on IOS-XE and classic IOS only. NX-OS, EOS and
  IOS-XR were captured on virtual devices, which have none, so those three and the ASA give CPU and memory.
- Stacks and modular chassis have not been tested.
- The CPU is the five-minute average on classic IOS, IOS-XR and ASA, and the use at that moment on
  IOS-XE, NX-OS and EOS.

**IOS-XE**

- BGP and OSPF take more than one command each. IOS-XE has no "vrf all" form
  for them and their tables don't name the VRF, so pyNSV reads it from the BGP
  neighbour list and from `show vrf`.
- The OSPF neighbour tables have no area. It comes from `show ip ospf neighbor
  detail` and `show ospfv3 vrf * neighbor detail`, one more command for each
  feature. The second also has the neighbour's link-local address. An image
  that doesn't know `show ospfv3 vrf *` reports OSPFv3 neighbours with neither.
- Routes use `show ip route vrf *`, and plain `show ip route` on images that
  don't know it. Those report the default VRF only.
- OSPFv3 uses `show ospfv3 vrf * neighbor`, because `show ospfv3 neighbor`
  lists the default VRF only. Images with no VRFs get `show ospfv3 neighbor`,
  and images from before OSPFv3 had address families get `show ipv6 ospf
  neighbor`, which is the default VRF and IPv6 only.
- There is no `show ipv6 route vrf *`, so IPv6 routes cost one extra command per
  VRF: `show vrf` names the VRFs with an IPv6 address family, and each is asked
  for with `show ipv6 route vrf <name>`.
- IPv6 addresses are printed in upper case by the device and stored in lower
  case, so they match the other platforms.
- VRFs were tested on IOSv 15.9 and IOL 17.18. The Catalyst 9300, 9800 and
  2960X run the same commands cleanly but route nothing in a VRF, so they only
  prove the default table there.
- The 2960X (IOS 15.2) has no `show vrf` and no BGP; the 9800 has no BGP or
  OSPF commands. Those are reported as not supported, not as errors.
- Two BGP neighbours that never came up can swap between `idle` and `active`
  from one read to the next, which shows in a diff.
- BGP prefixes are counted where the summary lists a neighbour under IPv4 or
  IPv6 unicast, and under VPNv4 or VPNv6 unicast for a neighbour in a VRF. A
  neighbour in any other part of the summary is listed with its state and no
  address families: an EVPN session, or a VPNv4 session outside a VRF, whose
  count is of VPN routes.
- `(NoNeg)` in the BGP summary says that a family was not agreed, and nothing of the session. The
  state then comes from the neighbour list.
- Virtual images (IOSv, IOL) print no speed line, so `speed_mbps` is empty there.
- `show interfaces` doesn't list IPv6 addresses, so `ipv6` of an interface is `None`. The
  global ones are in the routing table, each as a `/128`.

**NX-OS**

- OSPF and OSPFv3 are read from the detail form of the neighbour command
  (`show ip ospf neighbors detail vrf all`), which has the area. It names the
  DR and BDR in place of the neighbour's role, so the role is worked out from
  them; on the lab's Nexus 9000v it matched the short form's own role column
  for every neighbour.
- OSPFv3 needs `feature ospfv3`. Without it the command is unknown and pyNSV
  reports OSPFv3 as not supported on that device.
- OSPFv3 carries IPv6 only. NX-OS 9.3 has no IPv4 address family under
  `router ospfv3`, so every OSPFv3 neighbour there is `ipv6`.
- `show interface` doesn't list IPv6 addresses, so `ipv6` of an interface is `None`. The
  global ones are in the routing table, each as a `/128`.
- A feature that isn't enabled (`feature bgp`, `feature ospf`, `feature lldp`)
  answers `% Invalid command`, so it is reported as not supported, the same as
  a feature the image doesn't have.
- A Nexus 9000v can show error counters that no port could reach. One port in
  the lab had about 1.8 × 10^19 input errors, and the number moves over days.
  pyNSV reads a count of 2^53 or more as not reported, on every platform.
- The JSON summary doesn't mark a BGP neighbour that is up without one of its
  address families. It shows `Established` and 0 prefixes, where the text output
  says `(No Cap)`. pyNSV works it out from the family's count of capable peers,
  which names the neighbour only when exactly as many neighbours are up with 0
  prefixes as the count says are missing. When it can't tell which neighbour it
  is, the family keeps a count of 0 for each of them.

- A VNI that floods to a multicast group has no `remote_vteps`. The switch keeps no list of who
  is in the group.
- A static VXLAN peer is listed whether or not it can be reached, because it is in the config.

**EOS**

- BGP takes three commands. `show ip bgp summary` and `show ipv6 bgp summary`
  list the neighbours activated for IPv4 and for IPv6 unicast. A neighbour
  activated only for another family, such as an EVPN overlay session, is in
  neither, so `show bgp neighbors` is read for those. Its JSON runs to about
  10 KB a neighbour.

**IOS-XR**

- The commands for "all VRFs" leave the default one out, so most features take two commands
  or more.
- OSPFv3 is read for IPv6 only. The IPv4 address family was not captured.
- A neighbour that carries only families other than IPv4 and IPv6 unicast appears with no
  address families.
- A subinterface has no error counters. The device shows none.
- A backup path, which the device marks `(!)`, is left out of the next hops.
- VLANs and spanning tree are not read.
- HSRP and VRRP were captured for IPv4 only, and IS-IS on a point-to-point link at level 2.

**ASA**

- It logs in and goes to enable mode, which most show commands need. The enable password is
  `PYNSV_ENABLE`, or the login's own if that isn't set.
- Its tables call an interface by its `nameif`, such as `outside`. pyNSV gives the interface its own
  name, such as `GigabitEthernet0/0`, so that the tables fit together. `show nameif` has the pairs.
- It has no LLDP.
- OSPFv3 is read for IPv6 only.
- Multiple contexts have not been tested. Failover with two active units, one for each group of
  contexts, is refused.
- Fans, temperature and power supplies are not read.
- A path through an ASA goes by its routes. What its rules let through is in
  [Firewalls](firewalls.md), and goes by the saved config.
- FTD has not been tested.

**Junos**

- The IPv6 table includes link-local and multicast entries (`fe80::.../128`,
  `ff02::2/128`), which the other platforms don't list.
- Classic Junos sends a number as the LLDP port ID (`528`), not the interface
  name, so `remote_port_id` can't be matched against interface names there.
- Classic Junos lists its internal `.local.` interface and its units along with
  the real ports.
- OSPF and OSPFv3 are read from `show ospf neighbor detail` and `show ospf3
  neighbor detail`. Junos has no role column in any form of the command, so the
  role is worked out from the DR and BDR the detail form names. This was read
  from Junos OS Evolved output only, on a segment with a DR; a point-to-point
  link was not captured on Junos.
- A BGP address family configured on one end only was not captured on Junos, so
  it is not known whether such a family reads as no count or as 0. A neighbour
  shut down in the config was captured on Junos OS Evolved only.
- Junos lists every BGP neighbour, so one that carries only families other than
  IPv4 and IPv6 unicast appears with no address families. That has not been
  tested.
- OSPFv3 reads the `ipv6-unicast` and `ipv4-unicast` realms. The multicast
  realms are left out.
- `show interfaces extensive` is large. Expect a few megabytes on a chassis with
  hundreds of ports.
- Units are listed as their own interfaces (`et-0/0/0.0`), since that is where
  the addresses live.

## Things every platform shares

- A command the device doesn't know is recorded as "not supported" for that
  device and doesn't fail the run. A switch with no BGP in its image is the
  usual case.
- A feature that is off ("% BGP not active") is an empty table.
- Old devices that only offer SHA-1 key exchange need `legacy_ssh: true` in the
  testbed. Lab nodes that are rebuilt often need `check_host_key: false`.
- A recording keeps replaying after an upgrade. Where a newer pyNSV asks a
  device a different command first, the replay uses the command the recording
  holds and reads what was known when it was made.
