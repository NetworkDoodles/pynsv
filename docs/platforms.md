# Platforms

What each platform has been run against, and what it can't tell you. Run
`pynsv collectors` for the exact command behind each feature.

## Tested against

| Platform | Devices and images | Notes |
|---|---|---|
| `iosxe` | Catalyst 9300 (17.9), Catalyst 9800 controller, 2960X (IOS 15.2), IOSv 15.9, IOL 17.18 | Classic IOS works under the same platform name |
| `nxos` | Nexus 9000v 9.3 | |
| `eos` | cEOS 4.37 | |
| `junos` | Junos OS Evolved 26.2 (vJunosEvolved) | Classic Junos has not been tested |

BGP, OSPF and LLDP were up on all four when the test cases under
`tests/golden/*/*/*live*` were captured.

## Known limits

**IOS-XE**

- Default VRF only. The plain `show` commands leave the others out.
- Virtual images (IOSv, IOL) print no speed line, so `speed_mbps` is empty there.

**NX-OS**

- A feature that isn't enabled (`feature bgp`, `feature ospf`, `feature lldp`)
  answers `% Invalid command`, so it is reported as not supported, the same as
  a feature the image doesn't have.

**EOS**

- Nothing known.

**Junos**

- No OSPF role: `show ospf neighbor` doesn't give one.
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
