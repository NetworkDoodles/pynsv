# Changelog

What changed in each release.

## Unreleased

### Added

- Devices from [SuzieQ](https://pynsv.readthedocs.io/en/latest/suzieq/) and from
  [Infrahub](https://pynsv.readthedocs.io/en/latest/infrahub/), as `suzieq:` and `infrahub:` in a
  testbed.
- `pynsv setup integration` asks for the address and the login of NetBox, ServiceNow and so on, tries
  them, and adds them to the testbed. `pynsv setup server` does the same for
  [a server](https://pynsv.readthedocs.io/en/latest/advanced-install/).
- An Ansible role, `networkdoodles.pynsv.server`, that installs the server and asks nothing.
- The documentation says how to set up single sign-on and how to open the pages, and has a section
  with [every integration](https://pynsv.readthedocs.io/en/latest/integrations/).

### Changed

- `pynsv vault set` leaves the vault alone when the value is in it already.

## 0.6.0 - 2027-01-01

Logins through a jump host, pyNSV on Windows, and the pages on a server for several people.

The server was tested with made-up devices, and signing in with a real Keycloak. Signing out at the
provider too was tested against a stand-in only. If you use it, please
[say how it went](https://gitlab.com/networkdoodles/pynsv/-/issues).

### Added

- [Jump hosts](https://pynsv.readthedocs.io/en/latest/getting-started/#through-a-jump-host):
  `jump: bastion.example.net` in a testbed, for every device or for one.
- [Windows](https://pynsv.readthedocs.io/en/latest/getting-started/#on-windows): `pynsv[ssh]`
  installs there and logs in with Netmiko.
- [A vault](https://pynsv.readthedocs.io/en/latest/vault/): `pynsv vault` keeps logins in one
  encrypted file, for a pyNSV that runs without anybody to type them. Needs `pynsv[vault]`.
- [A server](https://pynsv.readthedocs.io/en/latest/server/): `pynsv serve` puts the pages on a
  server for several people. They sign on with your identity provider over OpenID Connect, as
  viewers or as operators, and an audit log says who did what. Needs `pynsv[server]`.
- [An advanced install](https://pynsv.readthedocs.io/en/latest/advanced-install/) for that server: a
  locked-down Linux service with a script that installs and upgrades it, or a container you build.

### Changed

- The NetBox plugin and the Nautobot app are on PyPI: `pip install netbox-pynsv` and
  `pip install nautobot-pynsv`.
- A pyATS testbed whose connection has a `proxy` is no longer read directly: that device is left
  out, and the reason says which setting to use.

### Fixed

- A wrong password was sometimes reported as "permission denied" with Scrapli's own words around
  it. It now says that the device refused the username or password.
- `pynsv gui`: with an old version of Starlette, such as 1.0.0, another user or program on the same
  computer could get the report without the key. `pip install --upgrade starlette` closes that in
  pyNSV 0.5.0 and older as well.
- A password written into a testbed by mistake is no longer quoted in the message about it.
- The address of a device or a jump host can only be a name or an IP address. One from ServiceNow or
  SolarWinds could hold a shell command, which an older `ssh` would run on the way through a jump
  host.

## 0.5.0 - 2026-12-29

Upgrade if you use 0.4.0 or the MCP server: two of the fixes below are for results that could be
wrong.

SolarWinds, and logging in to ServiceNow with an OAuth client, were tested against stand-ins only.
If you use either, please [say how it went](https://gitlab.com/networkdoodles/pynsv/-/issues).

### Added

- **Cisco ASA.** `platform: asa` reads interfaces, BGP, OSPF, OSPFv3 and routes, and ARP, CPU and
  memory when asked. Built from ASAv output.
  [Platforms](https://pynsv.readthedocs.io/en/latest/platforms/) has the limits.
- **Failover pairs and VPN tunnels,** on ASA. `pynsv learn --also failover,vpn` reads which unit is
  active, whether the other is ready, and every site-to-site tunnel.
  [failover](https://pynsv.readthedocs.io/en/latest/models/#failover) lists the fields.
- **Cisco IOS-XR.** `platform: iosxr` reads interfaces, BGP, OSPF, OSPFv3, routes and LLDP, and
  bundles, ARP, HSRP and VRRP groups and IS-IS neighbours when asked. Built from XRv 9000 output.
  [Platforms](https://pynsv.readthedocs.io/en/latest/platforms/) has the limits.
- **Health:** CPU, memory, temperature, fans and power supplies, on IOS-XE, and CPU and memory on
  NX-OS, EOS and IOS-XR. `health: {every: {state: ok}}` in a check finds a dead power supply.
  [Health](https://pynsv.readthedocs.io/en/latest/models/#health) lists the fields.
- **VXLAN,** on EOS and NX-OS: each VNI with its VLAN or VRF and the switches it floods to.
  `pynsv learn --also vxlan` reads it.
- **Six more tables:** VLANs, port-channels, spanning tree, ARP, HSRP and VRRP groups, and IS-IS
  neighbours, on IOS-XE, NX-OS and EOS. `pynsv learn --also vlans,arp` reads them, and so does a
  check that is about one. [More tables](https://pynsv.readthedocs.io/en/latest/models/#more-tables)
  lists the fields.
- **Pages in a browser.** `pip install "pynsv[gui]"` adds `pynsv gui`: a dashboard, comparisons,
  checks, device tables, drawn paths, firewall rules and ready-made pipeline files, on your own
  machine.
  `pynsv gui --demo` shows it with a made-up network.
  [In a browser](https://pynsv.readthedocs.io/en/latest/gui/) has the details.
- **Arista's own tests.** `pip install "pynsv[anta]"`, and a check with `anta: catalog.yaml` runs an
  ANTA catalog over pyNSV's SSH login, with the results beside your other checks.
  [Arista's own tests](https://pynsv.readthedocs.io/en/latest/anta/) has the details.
- **Firewall rules as checks.** A check with `firewall: edge.cfg` and `flows:` says what a saved
  ASA or FTD config must allow and block. It needs no testbed, so a pipeline can judge a change of
  rules before it is made.
  [What a firewall lets through](https://pynsv.readthedocs.io/en/latest/checks/#what-a-firewall-lets-through)
  has the details.
- **More for MCP clients.** `pynsv_trace_path` follows a packet through a saved snapshot, and
  `pynsv_compare_paths` says what a change did to every path. `pynsv_run_checks` makes the checks
  you wrote down. `pynsv_firewall_flow` and `pynsv_firewall_rules` go by saved firewall configs.
  [MCP server](https://pynsv.readthedocs.io/en/latest/mcp/) says how to set them up.
- **Results on a ServiceNow change.** `pynsv check --change CHG0030001` adds a work note with the
  outcome and attaches the report. It logs in with a user name, an API key or an OAuth client.
  In `pynsv gui`, a comparison has a button for it, which shows the note before it is sent.
  [ServiceNow](https://pynsv.readthedocs.io/en/latest/servicenow/)
  has the details.
- **Devices from SolarWinds or ServiceNow.** `solarwinds:` or `servicenow:` in a testbed takes them
  from there. [From SolarWinds](https://pynsv.readthedocs.io/en/latest/solarwinds/) has the options.
- **Results in NetBox or Nautobot.** A plugin for each shows on a device's page which checks failed
  and why, and what changed. `pynsv check --send` puts the results there,
  and so does a button in `pynsv gui`.
  [Results in NetBox or Nautobot](https://pynsv.readthedocs.io/en/latest/results-in-netbox/) says
  how to install them.
- **Devices from NetBox or Nautobot.** A testbed can name one of them instead of listing its
  devices, and `pynsv devices` shows what comes out, and what is left out and why.
  [From NetBox or Nautobot](https://pynsv.readthedocs.io/en/latest/netbox/) has the options.
- **An Ansible collection.** `networkdoodles.pynsv` saves the state before a change, compares
  it afterwards and makes your checks, with the hosts and logins of your inventory.
  [With Ansible](https://pynsv.readthedocs.io/en/latest/ansible/) has a playbook.
- **Checks in YAML, without Python.** A file says what must be true: every BGP
  session up, two uplinks on each leaf, a route that must not be there.
  `pynsv check --checks FILE` holds the devices against it, alone or next to a
  baseline, and `--snapshot` does the same on a saved snapshot. A mistake in the file
  is found before any device is read. [Checks in YAML](https://pynsv.readthedocs.io/en/latest/checks/)
  has examples.
- **Checks on where packets go**, in the same file: a packet from leaf1 to a server arrives
  at leaf2, over two equal-cost ways, and never goes over the edge router.
- **A GitLab component and a GitHub Action.** A few lines put the check in a
  pipeline. [In a pipeline](https://pynsv.readthedocs.io/en/latest/ci/) shows both.
- **`--known-hosts FILE`** keeps the devices' SSH keys in a file next to the testbed.
  `pynsv learn` collects them there. `pynsv check` and `pytest` then log in only to
  a device whose key is in the file, whatever the testbed says.
- **Paths, from a snapshot.** `pynsv trace` shows every way a packet can take from a
  device to an address, and where each one ends. `pynsv paths` lists what goes round in a
  loop or gets lost. With two snapshots it lists what a change did to every path, also from
  devices whose own state didn't change. It needs no server and sends nothing.
  [Paths](https://pynsv.readthedocs.io/en/latest/paths/) has examples.
- **IPv6 addresses of an interface**, as `ipv6` in the `interfaces` model, on EOS and
  Junos. The model is still at version 1, so a baseline from an older release compares.
- **Firewall rules, from a saved config.** `pynsv flow` says whether an ASA or FTD
  lets a connection through, and which rule decides. `pynsv rules` lists the rules that
  can never match. With two configs it lists what the change lets through or blocks.
  Nothing is sent to the firewall. [Firewalls](https://pynsv.readthedocs.io/en/latest/firewalls/)
  has examples, and says what an FTD's config leaves open.

### Fixed

- **A BGP neighbour on IOS-XE that is down could read as established.** Where the summary says
  `(NoNeg)`, pyNSV took the session for up. It is also what a session can show after it went down, so
  one that carries only IPv6 could pass a check while it was dead. The state now comes from the
  neighbour itself. A recording from an older release doesn't have it, and gives `idle` where no
  other address family says that the session is up.
- **No neighbours on a Nexus is an empty table.** With OSPF or LLDP on and nobody there, NX-OS
  sends no JSON, and pyNSV said it could not read the feature.
- **Two devices that are read at the same moment no longer get mixed up.** The
  MCP server (since 0.2.0) and the `pynsv` command (since 0.4.0) log in to several
  devices at once. Two logins that started at the same instant could end up in one
  terminal. One of the devices then seemed not to answer. The other's password and
  commands could reach either of the two, so the results shown for it could come
  from the wrong device. In tests that kept starting logins together, between one
  in 300 and one in 2,000 went wrong. With an older release, `--workers 1` avoids
  it, as long as the MCP server isn't asked for two things at once.
- **Failed logins no longer add up to a crash.** They were left half open. In a
  program that keeps running, such as the MCP server, enough of them could take
  the whole program down.
- A failed login is reported once, without a line of Scrapli's own before it, and
  says so when the device refused the connection.

## 0.4.0 - 2026-12-27

No model changed, so a baseline saved by 0.2.0 or later still compares.

### Security

- **SSH host keys are checked now.** The docs said pyNSV checked them unless a
  device had `check_host_key: false`. It didn't: releases up to 0.3.1 accept any
  key, so a login could go to a machine that only pretends to be the device.
  pyNSV now remembers a device's key the first time it logs in, in
  `~/.ssh/known_hosts`, and refuses to log in if the key is a different one
  later. `check_host_key: strict` also refuses a device whose key isn't known
  yet. A lab node that gets new keys whenever it is rebuilt needs
  `check_host_key: false`.
- **A login never ends up in a snapshot.** An SSH library's error can quote it.
  `pynsv learn` now takes the username and password out of every error it saves,
  as the MCP server already did.

### Added

- **`pynsv check`**: one command that reads what a baseline holds from the devices
  and compares the two, for a pipeline or a change window.
- **Reports.** `pynsv check` and `pynsv diff` take `--report FILE`, as often as
  needed: JUnit (`.xml`), HTML, Markdown, JSON or text. `--format` picks what gets
  printed. [In a pipeline](https://pynsv.readthedocs.io/en/latest/ci/) has a job
  to copy for GitLab, GitHub Actions and Jenkins.
- **`pynsv learn` reads ten devices at a time.** `--workers` changes that. Five
  devices that don't answer now take 6 seconds instead of 51. `learn()` in Python
  takes `workers` too, and still reads one at a time unless told otherwise.

### Changed

- **`pynsv diff` says what it couldn't compare**, and exits with 2 when nothing
  changed but something is missing.
- A failed login says why: a changed host key, a refused password, a name that
  doesn't exist, an `ssh` program that isn't installed.

### Fixed

- **A diff of two snapshots that hold nothing no longer passes.** If no device had
  answered either time, `pynsv diff` printed "No changes." and exited with 0.
- One device failing in a way pyNSV didn't foresee no longer ends `pynsv learn`.
  It is recorded, and the other devices are still saved.

## 0.3.1 - 2026-12-26

No model changed shape, so a baseline saved by 0.2.0 or 0.3.0 still compares.

### Fixed

- **An impossible error counter is no longer listed as errors going up.** A
  virtual Nexus 9000v can show about 1.8 × 10^19 input errors on a port, and
  the number moves over days. `in_errors` and `out_errors` are now `None` when
  a device gives a count of 2^53 or more, on every platform. A diff no longer
  takes such a number from an older snapshot as a count either. It names the
  counter as left out.

## 0.3.0 - 2026-12-26

No model changed, so a baseline saved by 0.2.0 still compares.

### Changed

- **A diff always lists an error counter that went up.** `in_errors` and
  `out_errors` used to be left out of a diff unless asked for. A rise is now
  listed by `pynsv diff` (marked `^`), by the `diff` function (kind `rose`) and
  by the MCP server's change check, where it makes the verdict `changed`. A
  counter that stayed or fell is still left out unless asked for. A check that
  answered `unchanged` on a port with a steady error rate now lists that port.

### Added

- **The MCP server names what a check left out.** Every answer from
  `pynsv_check_baseline` and `pynsv_diff_snapshots` carries `ignored_fields`:
  by feature, the fields that differed and were not listed.
  `pynsv_list_features` gives the counters that are listed when higher as
  `listed_when_higher`.
- `diff` takes `left_out`, a dict it fills with the same names.

## 0.2.0 - 2026-12-25

Three models changed, so take a new baseline after upgrading. A diff against a
snapshot saved by 0.1.0 names the model that changed, in one line per device,
instead of listing every neighbour.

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
- **OSPF neighbours have their area on every platform.** Only EOS filled in
  `area` before. IOS-XE now sends `show ip ospf neighbor detail` and `show
  ospfv3 vrf * neighbor detail` as well, and NX-OS and Junos are read from the
  detail form of their neighbour commands. Junos neighbours gain a `role`,
  worked out from the segment's DR and BDR, and IOS-XE OSPFv3 neighbours gain
  their link-local `address`. The `ospf` model is at version 2 for it. A device
  or a recording without the detail form still reads, without those fields.
- **`ospfv3` keys now carry the address family.** OSPFv3 runs once per address
  family, so a router that carries IPv4 and IPv6 is a neighbour twice on the
  same interface. Each neighbour has an `address_family` (`ipv4` or `ipv6`) and
  is keyed `vrf|address_family|neighbor_id|interface`.

### Added

- **An MCP server.** `pip install "pynsv[mcp]"` adds a `pynsv-mcp` command that
  gives an MCP client eight tools: list the devices and the features, read
  state, take and list snapshots, compare two of them, check live state against
  a saved baseline in one call, and parse pasted output. It runs on standard
  input and output and sends only `show` commands. The testbed and the snapshot
  directory come from the server's own configuration, never from a tool
  argument. Answers are paged, a device that can't be read is reported as that,
  and login values are removed from every error, log line and saved snapshot.
  See [docs/mcp.md](docs/mcp.md).
- `pynsv.pyats_testbed.load_pyats_testbed` reads a pyATS testbed file as a pyNSV
  testbed: the OS, the SSH address and port, and the `%ENV{...}` names of the
  login. A login written in the file is never read: that device is left out,
  with the reason. The MCP server recognises the format on its own.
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
