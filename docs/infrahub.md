# From Infrahub

A testbed can take its devices from [Infrahub](https://github.com/opsmill/infrahub). pyNSV only
reads from it. From the release after 0.6.0.

```yaml
# testbed.yaml
infrahub:
  url: https://infrahub.example.com
  filters: {status__value: active}
```

```bash
export INFRAHUB_TOKEN=...
pynsv devices --testbed testbed.yaml
```

Every command that takes a testbed works with it. Devices of your own can be written
[next to it](netbox.md#your-own-additions).

!!! note
    This was built from the documentation of Infrahub and tested against a stand-in for it, not yet
    on a live one. `pynsv devices` logs in to no device, so it is a safe first try.

## Your schema

Every Infrahub has a schema of its own. What pyNSV asks for by default fits the base schema of
OpsMill's [schema library](https://github.com/opsmill/schema-library). For another one, say where
things are:

```yaml
infrahub:
  url: https://infrahub.example.com
  kind: InfraDevice
  address: mgmt_ip__value
  platform: os__value
```

| Option | By default |
|---|---|
| `kind` | `DcimDevice` |
| `name` | `name__value` |
| `address` | `primary_address__address__value` |
| `platform` | `platform__name__value` |

They are written like Infrahub's own filters. `platform__name__value` is the name of the platform
that the device points to, and `os__value` is a field of the device itself.

## Other options

| Option | What it is |
|---|---|
| `url` | The address of Infrahub. |
| `branch` | The branch to read. Without it, the default branch. |
| `filters` | Which devices, with the filters of your schema: `{role__value: [leaf, spine]}`. Of several values, one has to fit. |
| `platforms` | What the name of a platform stands for: `{Campus switch: iosxe}`. This goes first. |
| `token_env` | The environment variable with the token, if it has another name. |
| `ca_file` | A certificate authority of your own. |
| `verify` | `false` accepts any certificate. Whoever is in between can then read the token. |

Names such as `Cisco IOS-XR`, `Arista EOS` and `Juniper Junos` are known. A device without a name, an
address or a platform that pyNSV can read is left out, and `pynsv devices` says why.

Without a filter, devices that are planned or switched off are in the list too. That is why the
example has one for the status.
