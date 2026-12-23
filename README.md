# netplumb

Multi-vendor network state testing. netplumb logs in to devices, reads their
state with `show` commands, turns it into the same model on every platform, and
lets you snapshot it, diff it, and assert on it from pytest.

It is open source all the way down: no compiled core, and every parser is a
short function you can read and fix.

> **Status: early.** `netplumb` is a working name. The collectors pass their
> tests against hand-written sample output in each platform's documented format.
> **None has been run against a real device yet**, and the SSH transport has not
> been exercised. Expect field-level fixes once it meets real hardware.

## What it reads

| Feature | Cisco IOS-XE | Cisco NX-OS | Arista EOS | Juniper Junos |
|---|---|---|---|---|
| Interfaces | text | JSON | JSON | JSON |
| BGP neighbours | text | JSON | JSON | JSON |
| OSPF neighbours | text | JSON | JSON | JSON |
| Routing table (IPv4) | text | JSON | JSON | JSON |
| LLDP neighbours | text | JSON | JSON | JSON |

IOS-XE text is parsed with [ntc-templates](https://github.com/networktocode/ntc-templates).
The others use the device's own JSON. `netplumb collectors` lists the exact
command each one sends. [docs/models.md](docs/models.md) describes every field.

netplumb only reads. It refuses to send anything that isn't a single `show`
command, and it never enters config mode.

## Try it without a network

The example replays recorded output for two devices, before and after a change
that takes down a link.

```bash
git clone <this repo> && cd netplumb
uv sync
cd examples/prepost

# Compare two points in time
uv run netplumb learn --testbed testbed.yaml --replay recordings/after -o after.snapshot.json
uv run netplumb diff baseline.json after.snapshot.json
```

```
leaf1  bgp  ~ neighbors / default|10.0.12.2 / prefixes_received: 12 -> None
leaf1  bgp  ~ neighbors / default|10.0.12.2 / state: 'established' -> 'idle'
leaf1  interfaces  ~ interfaces / Ethernet1 / oper_up: True -> False

3 changes.
```

Error counters moved too, on both devices. A diff leaves counters out unless you
pass `--include-volatile`.

The same check as a test, which fails on the device that changed:

```bash
uv run pytest --testbed testbed.yaml --replay recordings/after
```

## Against real devices

```yaml
# lab.yaml
devices:
  leaf1:
    host: 192.0.2.11
    platform: eos        # iosxe, nxos, eos or junos
```

```bash
uv sync --extra ssh
export NETPLUMB_USERNAME=... NETPLUMB_PASSWORD=...
uv run netplumb learn --testbed lab.yaml --record recordings/today -o today.snapshot.json
```

Passwords are read from the environment and are not accepted in the testbed
file. `--record` saves what each device said, with passwords and keys removed,
so the run can be replayed later or turned into a test case. Read a recording
before you share it: the scrubbing is a safety net, not a guarantee.

## Writing tests

A test that takes `device` runs once per device in the testbed. `learn` returns
a feature's model.

```python
def test_no_bgp_session_is_down(device, learn):
    down = [p.address for p in learn(device, "bgp").neighbors.values()
            if p.state != "established"]
    assert not down, f"{device.name}: BGP down to {', '.join(down)}"
```

```bash
pytest --testbed lab.yaml                        # live, over SSH
pytest --testbed lab.yaml --record recordings    # live, and keep what devices said
pytest --testbed lab.yaml --replay recordings    # no network
```

Mark a test `@pytest.mark.live` if it only makes sense against real devices; it
is skipped under `--replay`.

## What it doesn't do yet

- Push configuration, reload devices or load images.
- Handle dual-supervisor or stacked devices specially.
- Read non-default VRFs on IOS-XE, or IPv6 routes anywhere.
- gNMI, NETCONF or REST transports.

## Contributing

The most useful thing you can send is real device output and what it should
normalize to. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache-2.0.
