# From SolarWinds

A testbed can take its devices from the nodes in SolarWinds. pyNSV only reads from it.

```yaml
# testbed.yaml
solarwinds:
  url: https://orion.example.com
  filters: {Vendor: [Cisco, Arista], CustomProperties.Site: ams}
```

```bash
export SOLARWINDS_USERNAME=... SOLARWINDS_PASSWORD=...
pynsv devices --testbed testbed.yaml
```

Every command that takes a testbed works with it. Devices of your own can be written
[next to it](netbox.md#your-own-additions).

!!! note
    This was built from the documentation of SolarWinds and tested against a stand-in for it, not
    yet on a live one. `pynsv devices` logs in to no device, so it is a safe first try.

## Options

| Option | What it is |
|---|---|
| `url` | The address of the SolarWinds server. Without a port, 17774 is used. Versions before 2023.1 need `:17778`. |
| `filters` | Which nodes, by the fields of `Orion.Nodes`. Of several values, one has to fit. |
| `platforms` | What a machine type stands for: `{Catalyst 9300: iosxe}`. This goes first. |
| `username_env`, `password_env` | The environment variables with the login, if they have other names. |
| `ca_file` | A certificate authority of your own. SolarWinds often has a certificate it made itself. |
| `verify` | `false` accepts any certificate. Whoever is in between can then read the login. |

An account that can only view nodes is enough.

## What it takes from a node

- **The name** is the caption.
- **The address** is the polling address.
- **The platform** comes from the description that the device gives over SNMP, such as `Cisco NX-OS`
  or `Arista Networks EOS`. A node that is only pinged has none, so give its machine type a platform.

A node without one of these is left out, and `pynsv devices` says why. Nodes that are down or
unmanaged are not left out, because a change is often made while they are.
