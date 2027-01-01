# From SuzieQ

A testbed can take its devices from [SuzieQ](https://github.com/netenglabs/suzieq): the ones it
polls. pyNSV only reads from it, and needs SuzieQ's REST server to run. From the release after 0.6.0.

```yaml
# testbed.yaml
suzieq:
  url: https://suzieq.example.com:8000
  filters: {namespace: ams}
```

```bash
export SUZIEQ_TOKEN=...         # the API_KEY in SuzieQ's own settings
pynsv devices --testbed testbed.yaml
```

Every command that takes a testbed works with it. Devices of your own can be written
[next to it](netbox.md#your-own-additions).

pyNSV takes the list of devices from SuzieQ, and not the state it has collected. It reads that from
the devices themselves, at the moment you ask.

This was tried with SuzieQ 0.26.1 and the sample data that comes with it.

## Options

| Option | What it is |
|---|---|
| `url` | The address of the REST server. Without a port, 8000 is used. |
| `filters` | Which devices: `namespace`, `hostname`, `address`, `os`, `vendor`, `model`, `version` and `status`. Of several values, one has to fit. SuzieQ's own `!` and `~` work in most of them. |
| `platforms` | What an `os` or a `model` stands for: `{our-os: eos}`. This goes first. |
| `token_env` | The environment variable with the key, if it has another name. |
| `ca_file` | A certificate authority of your own. |
| `verify` | `false` accepts any certificate. Whoever is in between can then read the key. |

SuzieQ comes with an example key and an example certificate that everybody knows. Replace both.

## What it takes from a device

- **The name** is the hostname. Two namespaces can have a device with the same name. pyNSV leaves
  both out, so choose a namespace with a filter.
- **The address** is the one SuzieQ polls, with its port if it has one of its own.
- **The platform** is the `os`. Servers and systems that pyNSV can't read, such as Cumulus, are left
  out.

`pynsv devices` says which devices are left out, and why. Those SuzieQ can't reach right now are not
left out, so that a device that is down shows up as one that doesn't answer.
