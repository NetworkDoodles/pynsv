# Devices from NetBox or Nautobot

A testbed can take its devices from NetBox or Nautobot, so there is one list to keep. pyNSV only
reads from them, unless you ask it to [send its results there](results-in-netbox.md).

```yaml
# testbed.yaml
netbox:
  url: https://netbox.example.com
  filters: {site: ams, role: [leaf, spine]}
```

```bash
export NETBOX_TOKEN=...
pynsv devices --testbed testbed.yaml
```

```
leaf1   eos     192.0.2.11
leaf2   eos     192.0.2.12
spine1  nxos    192.0.2.1

Left out: 2
fw1    pyNSV can't read platform panos
leaf3  it has no primary address
```

Every command that takes a testbed works with it, and so do the pytest plugin, the GUI and the MCP
server. For Nautobot, write `nautobot:` and set `NAUTOBOT_TOKEN`.

## Options

| Option | What it is |
|---|---|
| `url` | The address of NetBox or Nautobot. |
| `filters` | Which devices, with the filters of its REST API. Without a `status`, only active devices. |
| `platforms` | What your own platform names stand for: `{campus-switch: iosxe}`. |
| `token_env` | The environment variable with the token, if it isn't `NETBOX_TOKEN` or `NAUTOBOT_TOKEN`. |
| `ca_file` | A certificate authority of your own. |
| `verify` | `false` accepts any certificate. Whoever is in between can then read the token. |

A token that can only read devices, platforms and IP addresses is enough. NetBox tokens of both
kinds work.

## What it takes from a device

- **The address** is the primary IP address.
- **The platform** is found by its slug or name in NetBox, such as `ios`, `cisco-ios-xe`, `iosxr`,
  `cisco-asa`, `nx-os`, `arista-eos` or `junos`. In Nautobot, by its network driver first, then by its name.

A device without one of these is left out, and `pynsv devices` says why. `learn` and `check` say how
many were left out.

## Your own additions

Devices can be written next to it. What is written goes first, so this adds one device and changes
an option of another:

```yaml
netbox:
  url: https://netbox.example.com
devices:
  lab1: {host: 192.0.2.60, platform: eos}
  old-switch: {legacy_ssh: true}
```

Logins don't come from NetBox or Nautobot. They are read as [always](getting-started.md).

## Good to know

- `filters` with a name that NetBox doesn't know are refused. NetBox itself ignores them and gives
  every device.
- The token is only sent to `url`. If that address redirects to another one, write the other one.
- The GUI and the MCP server ask again after a minute.
