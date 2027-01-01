# MCP server

pyNSV has an MCP server, so an MCP client (an assistant or an agent) can read
network state, save snapshots and compare them. It is as read-only as the rest
of pyNSV: devices get `show` commands and nothing else.

```bash
pip install "pynsv[mcp,ssh]"
```

That adds the official MCP Python SDK and a `pynsv-mcp` command. It needs pyNSV
0.2.0 or later. The server never calls a language model and needs no API key.

## Start it

The server speaks MCP on standard input and output, so it is the client that
starts it. Most clients take a block like this one:

```json
{
  "mcpServers": {
    "pynsv": {
      "command": "pynsv-mcp",
      "env": {
        "PYNSV_TESTBED": "/home/me/lab.yaml",
        "PYNSV_SNAPSHOT_DIR": "/home/me/pynsv-snapshots",
        "PYNSV_USERNAME": "...",
        "PYNSV_PASSWORD": "..."
      }
    }
  }
}
```

If your client passes its own environment on to the servers it starts, export
the login in the shell and leave it out of the file.

| Option | Environment | What it sets |
|---|---|---|
| `--testbed FILE` | `PYNSV_TESTBED` | The devices to read: a pyNSV testbed (YAML or CSV) or a pyATS one. |
| `--testbed-format` | `PYNSV_TESTBED_FORMAT` | `auto` (the default), `pynsv` or `pyats`. |
| `--snapshot-dir DIR` | `PYNSV_SNAPSHOT_DIR` | Where named snapshots are written and read. |
| `--checks FILE` | `PYNSV_CHECKS` | Your [checks in YAML](checks.md), a file or a folder of them. |
| `--firewall-dir DIR` | `PYNSV_FIREWALL_DIR` | Saved [ASA and FTD configs](firewalls.md). |
| `--replay DIR` | `PYNSV_REPLAY` | Answer from recordings in `DIR`. No network. |
| `--workers N` | `PYNSV_MCP_WORKERS` | How many devices to read at once, 1 to 16. Default 4. |
| `--log-level` | `PYNSV_MCP_LOG_LEVEL` | What to log to standard error. Default `WARNING`. |

An option on the command line wins over the environment. The login comes from
the environment or a [vault](vault.md): `PYNSV_USERNAME` and `PYNSV_PASSWORD`, or whatever
variables the testbed names for a device. An ASA can also need `PYNSV_ENABLE`.

These are fixed when the server starts. No tool takes a file name or a path, so
a client can't point the server at a different testbed or write a snapshot
anywhere else. A firewall config goes by its name in the directory. The testbed,
the checks and the configs are read again on every call, so you can edit them
without restarting.

The testbed can take its devices from [NetBox, Nautobot](netbox.md),
[SolarWinds](solarwinds.md), [SuzieQ](suzieq.md), [Infrahub](infrahub.md) or
[ServiceNow](servicenow.md) too.

Without a testbed the server still starts: `pynsv_list_features` and
`pynsv_parse_output` work, and the others say what is missing.

## Try it without a network

The example in the repository replays two devices after a change that took a
link down, and has a baseline from before it. From `examples/prepost`, with
`pynsv[mcp]` installed:

```python
import anyio
from mcp import Client, StdioServerParameters

server = StdioServerParameters(command="pynsv-mcp", args=[
    "--testbed", "testbed.yaml", "--snapshot-dir", ".", "--replay", "recordings/after"])


async def main():
    async with Client(server) as client:
        result = await client.call_tool("pynsv_check_baseline", {"baseline": "baseline"})
        answer = result.structured_content
        print(answer["verdict"], answer["summary"])
        for change in answer["changes"]:
            print(change)

anyio.run(main)
```

```
changed {'changes': 5, 'by_device': {'leaf1': 4, 'r1': 1}, 'by_feature': {'interfaces': 3, 'bgp': 2}, 'by_kind': {'changed': 3, 'rose': 2}}
{'device': 'leaf1', 'feature': 'bgp', 'kind': 'changed', 'key': 'default|10.0.12.2', 'field': 'address_families.ipv4.prefixes_received', 'before': 12, 'after': None}
{'device': 'leaf1', 'feature': 'bgp', 'kind': 'changed', 'key': 'default|10.0.12.2', 'field': 'state', 'before': 'established', 'after': 'idle'}
{'device': 'leaf1', 'feature': 'interfaces', 'kind': 'changed', 'key': 'Ethernet1', 'field': 'oper_up', 'before': True, 'after': False}
{'device': 'leaf1', 'feature': 'interfaces', 'kind': 'rose', 'key': 'Management1', 'field': 'in_errors', 'before': 0, 'after': 17}
{'device': 'r1', 'feature': 'interfaces', 'kind': 'rose', 'key': 'GigabitEthernet1', 'field': 'in_errors', 'before': 3, 'after': 9}
```

The same five lines `pynsv diff` prints in [Getting started](getting-started.md).
The two with the kind `rose` are error counters that went up.

## The tools

| Tool | What it does |
|---|---|
| `pynsv_list_devices` | The devices in the testbed: name, platform, address, and whether a login is set for each. |
| `pynsv_list_features` | The tables it can read, the fields of each, the filters it takes and the commands sent per platform. |
| `pynsv_get_state` | One feature from the chosen devices, live or from a saved snapshot. |
| `pynsv_take_snapshot` | Read the devices and save the result under a name. |
| `pynsv_list_snapshots` | The saved snapshots, newest first. |
| `pynsv_diff_snapshots` | What differs between two saved snapshots. |
| `pynsv_check_baseline` | Read the devices now and compare them with a saved snapshot, in one call. |
| `pynsv_trace_path` | The way a packet goes from a device to an address, by a saved snapshot. |
| `pynsv_compare_paths` | What a change did to every path, by two saved snapshots. |
| `pynsv_run_checks` | Make your checks, on the devices or on a saved snapshot. |
| `pynsv_firewall_flow` | What an ASA or FTD does with a connection, by its saved config. |
| `pynsv_firewall_rules` | The rules that do nothing, or what a change of rules lets through or blocks. |
| `pynsv_parse_output` | Turn pasted `show` output into the model. No device, no testbed. |

Only `pynsv_take_snapshot` writes anything, and what it writes is one new file
in the snapshot directory. The tools are marked that way, so a client that asks
before a tool changes something asks for that one alone.

The JSON Schema of each model is a resource: `pynsv://schema/interfaces`,
`pynsv://schema/bgp` and so on.

There is no tool that sends a command of the caller's choosing.

## The change check

This is the sequence the server is built around:

1. Before the change, `pynsv_take_snapshot` with a name such as `before-chg-1234`.
2. Make the change, by whatever means you make changes.
3. `pynsv_check_baseline` with that name. It reads the same devices and features
   again and returns what differs.

The answer carries a `verdict`:

| Verdict | Meaning |
|---|---|
| `unchanged` | Everything in the baseline was read again and nothing differs. |
| `changed` | Something differs. `changes` lists each difference with the value before and after. |
| `incomplete` | Nothing differs in what was read, but something could not be read. |

`complete` is false whenever something in the baseline could not be compared,
whatever the verdict, and `not_compared` says what and why. A device that didn't
answer is listed there, never as a list of removed neighbours. A feature the
device has never had (`not_supported` before and after) is listed there too, but
it doesn't make the check incomplete.

A BGP session that is down moves between `idle`, `connect` and `active` by
itself. The check takes those as one: it lists a session that went down or came
up, and not one that was down before and still is. A neighbour shut down in the
config has `admin_up` false, so a session taken down on purpose shows that
change beside the change of `state`.

A baseline saved by an earlier release can hold a model in its old shape. Its
rows are not compared with the new ones. Each device is listed in `not_compared`
for that feature with `"reason": "model_changed"`, and the fix is to take a new
baseline.

An interface error counter that went up is always listed, with the kind `rose`,
whether or not the change was meant to touch that port, and it makes the
verdict `changed`. One that stayed or fell, which is what clearing the counters
or a reload does, is left out.

`ignored_fields` names, by feature, every field that differed and was left out:
an error counter that fell, or the `state` of a BGP session that moved between
down states. It is empty when nothing was left out. Pass `include_volatile` to
list those as well.

To keep the state after the change as well, take a second snapshot and use
`pynsv_diff_snapshots`.

## Where packets go

A list of changed routes doesn't say what became of the traffic. These two do, by the
routing tables in saved snapshots, so take the snapshots of every device:

- `pynsv_trace_path` follows a packet from a device to one address. `path` is the way in one
  line, `hops` has the route each device uses, and `arrives` is `true`, `false`, or `null`
  if it can't be told.
- `pynsv_compare_paths` follows every destination from every device in both. `changes` has
  what no longer arrives first, with the devices and destinations it concerns and an
  example before and after.

A device whose routes weren't read is listed, and a path that needs it isn't called fine.
Neither tool looks at access lists or firewall rules. [Paths](paths.md) says how the way
is worked out.

## Your own checks

`pynsv_run_checks` makes the checks in the file that `PYNSV_CHECKS` names: on the state, on
where packets go, on what a firewall allows, and [Arista's own tests](anta.md) if
`pynsv[anta]` is installed. The client can't change them or add its own. It reads only the
tables the checks need, and saves nothing.

`verdict` is `passed`, `failed` or `incomplete`. `results` lists the failed ones first, with
the reasons. `not_checked` means that something the check needs wasn't read.

With `snapshot` it makes them on a saved snapshot. ANTA's tests ask the switch itself, so
there they are `not_checked`.

## What a firewall does

Both tools go by the configs in `PYNSV_FIREWALL_DIR` and ask the firewall nothing.
[Firewalls](firewalls.md) says what to save, and what an FTD's config leaves open.

- `pynsv_firewall_flow` takes the two addresses and a service such as `tcp/443`. `verdict` is
  `allowed`, `blocked` or `unsure`, and `depends_on` says what would settle it.
- `pynsv_firewall_rules` without a name lists the configs. With one, it finds the rules that
  can never match. With `compare_with` as well, it says which connections a change of rules
  lets through or blocks.

## What an answer looks like

Every answer is a JSON object with a `status`:

| Status | Meaning |
|---|---|
| `ok` | Everything asked for was done. |
| `partial` | Some devices or features could not be read. The answer says which. A snapshot or check is still `ok` when all that is missing is a feature a device doesn't run. |
| `failed` | Nothing could be read. |
| `refused` | The request was not acceptable. `error` says why, and usually what would work. |

```json
{"status": "refused",
 "error": {"code": "unknown_device",
           "message": "no device named spine9 in the testbed",
           "hint": "devices: leaf1, r1"}}
```

A refusal comes back as an ordinary answer. A client that hides the detail of
MCP errors from its model still passes the reason on.

A device or feature that could not be read has a status of its own:

| Status | Meaning |
|---|---|
| `unreachable` | The connection or the login failed. |
| `no_credentials` | The login variables for the device are not set. |
| `not_supported` | The device doesn't know the command: its image lacks the feature. |
| `parse_error` | The device answered, but not in a form the collector can read. |
| `read_error` | The command failed. |
| `no_collector` | pyNSV has no collector for that feature on that platform. |
| `not_recorded` | Under `--replay`: there is no recording for it. |
| `not_collected` | The snapshot being read never asked for it. |
| `internal_error` | A bug in pyNSV. The traceback is in the server's log. |

A snapshot keeps a failure as text, so one read back from a snapshot is
reported as `unreachable` or `read_error` with the original text beside it.

### Size

A routing table can hold thousands of routes, so answers are bounded.
`pynsv_get_state` returns a count and a breakdown for each device (BGP sessions
by state, routes by protocol and VRF) and then one page of records: 25 unless
asked, 200 at most, and never more than about 20,000 characters. `has_more` and
`next_offset` say whether there is another page. `limit: 0` returns the counts
alone.

Filters narrow the records before they are paged:

| Filter | Applies to | Matches |
|---|---|---|
| `vrf` | bgp, ospf, ospfv3, routes, arp, isis, vxlan | The VRF by name. |
| `prefix` | routes | With a mask, that prefix and every route inside it. A bare address, the route each device would use to reach it. |
| `protocol` | routes | `connected`, `static`, `bgp`, `ospf` and the rest. |
| `neighbor` | bgp, ospf, ospfv3, lldp, arp, isis | An address or router ID. For LLDP, a system name, chassis ID or management address. For IS-IS, its name. |
| `interface` | interfaces, ospf, ospfv3, routes, lldp, port_channels, spanning_tree, arp, gateways, isis, vpn | The interface, abbreviated or not. For routes, the next hop's interface. |
| `state` | interfaces, bgp, ospf, ospfv3, spanning_tree, gateways, isis, health, failover, vpn | `up`, `down` or `admin_down` for interfaces. The protocol's own states for the others. |

Fields a device didn't report are left out of a record.

## Snapshots

Snapshots are the same files `pynsv learn` writes, so the two can be mixed: a
baseline taken on the command line can be checked through the server, and the
other way round. They live in the snapshot directory as `<name>.json`.

A name is up to 64 letters, digits, dots, dashes and underscores, starting with
a letter or a digit. Anything else is refused, which keeps every snapshot
inside the directory. A snapshot is never overwritten: taking one under a name
that exists is refused. Files are written readable by their owner only.

The extra Genie commands a snapshot from `pynsv learn --genie` holds are not
compared by the server. An answer that leaves them out says so.

## pyATS testbeds

If you already keep a pyATS testbed, point `PYNSV_TESTBED` at it. pyNSV takes
this much from each device and ignores the rest:

- `os`, which must be `iosxe`, `nxos`, `eos`, `junos`, `iosxr` or `asa`.
- The address and port of its SSH connection: the one `connections.defaults.via`
  names, otherwise the first with `protocol: ssh`.
- The names of the environment variables that hold the login, from the
  `default` credential of the connection, the device or the testbed, whichever
  is nearest.

```yaml
testbed:
  credentials:
    default:
      username: "%ENV{LAB_USERNAME}"
      password: "%ENV{LAB_PASSWORD}"
devices:
  r1:
    os: iosxe
    connections:
      ssh:
        protocol: ssh
        ip: 192.0.2.41
```

A login must be an `%ENV{NAME}` reference. A username or password written in
the file is never read: that device is left out, and `pynsv_list_devices`
lists it under `left_out` with the reason. Devices running anything else, or
with no SSH connection, are left out the same way. No other markup is
evaluated, no class named in the file is imported, and a file that `extends`
another is refused.

Host keys are checked, as they are for a pyNSV testbed. `ssh_options` in the
file are not read. The settings pyATS has no field for go under `custom`:

```yaml
    custom:
      pynsv:
        check_host_key: false    # lab nodes rebuilt with new host keys
        legacy_ssh: true         # old devices that need SHA-1 key exchange
        platform: eos            # if os isn't one of pyNSV's names
        jump: bastion.example.net    # instead of a proxy, which pyNSV doesn't follow
```

The same loader is there for your own code:

```python
from pynsv.pyats_testbed import load_pyats_testbed

found = load_pyats_testbed("testbed.yaml")
found.testbed      # a pyNSV Testbed
found.skipped      # {'jump': "its os is 'linux'; pyNSV reads iosxe, nxos, eos, junos, iosxr, asa"}
```

## Logins

The server reads a login from the environment when it opens a connection and
holds it in memory only. An SSH library's error can quote the login it was
given, so every error text goes through a filter before it is returned, logged
or saved in a snapshot: the values of the login variables are replaced with
`<redacted>`.

Parsed state is not filtered. It comes from `show` commands through typed
parsers, and replacing a login that happens to be a common word would corrupt
it. If a device prints a secret in the output of one of the commands
`pynsv_list_features` lists, it will be in the answer. No feature reads
configuration. The firewall tools quote access rules, NAT rules and lines they didn't
understand from the configs you saved, and never the whole file.

Why a testbed failed to load is reported by position and by field name, never
by quoting the file.

## What it doesn't do

- Send configuration, or any command a caller makes up.
- Put results in ServiceNow, NetBox or Nautobot. That changes something for other people, so a
  person does it, with `pynsv check --change` or `--send`, or in `pynsv gui`.
- Serve over HTTP. It is a local server on standard input and output.
- Record. To make recordings, use `pynsv learn --record`.
