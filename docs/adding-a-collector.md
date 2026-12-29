# Adding a collector

A collector is a command and a function. This is the whole of the EOS BGP one:

```python
@collector("eos", "bgp", "show ip bgp summary vrf all | json")
def bgp(output: str) -> BgpNeighbors:
    data = load_json(output, "show ip bgp summary vrf all")
    ...
    return BgpNeighbors(neighbors=out)
```

The decorator registers it. Nothing else needs to change: `learn`, the pytest
`learn` fixture and `pynsv parse` find it through the registry.

## When one command isn't enough

Some CLIs can't answer in one command. Two options cover that:

```python
@collector("iosxe", "routes", "show ip route vrf *", fallback="show ip route")
def routes(output: str) -> Routes: ...

@collector("iosxe", "ospf", "show ip ospf neighbor", context="show vrf")
def ospf(output: str, vrf_table: str = "") -> OspfNeighbors: ...
```

`fallback` is sent when the device doesn't know the first command, and its
output goes to the same function. Give a tuple to try several in order.
`context` is a second command whose output
arrives as a second argument; a device that doesn't know it gets an empty
string, so the function has to cope without it. In a golden case the second
command's output goes in `context.txt`. Give a tuple to send several: their
outputs arrive one after another in that argument, and go in `context.txt` the
same way. `load_json_documents` reads them back when they are JSON. Tell them
apart by what they hold, because any of them can be missing.

A table with no "all VRFs" form needs a command per VRF. `each` names the
command that lists them, the command to repeat, and a function that reads the
names out of the listing:

```python
@collector("iosxe", "routes", "show ip route vrf *", fallback="show ip route",
           context="show ipv6 route",
           each=Each("show vrf", "show ipv6 route vrf {name}", _ipv6_vrfs))
```

Each answer is added to the end of the second argument, so in a golden case
they go in `context.txt` after the `context` command's output.

If the second command is needed to get a fact right and it is missing, raise
`ParseError`. Don't fill the gap with a default.

## A new feature on an existing platform

1. Pick the command. Prefer structured output.
2. Capture real output into `tests/golden/<platform>/<feature>/basic/input.txt`.
3. Write the function in `src/pynsv/collectors/<platform>.py`, returning the
   feature's model from `pynsv.models`.
4. Generate and read `expected.json` (see CONTRIBUTING.md).
5. Add a second case that covers an edge: no entries, one entry (NX-OS and
   Junos change shape), more than one VRF.

`tests/test_golden.py` fails until every platform has two cases for each of the usual six
features, and for any of [the others](models.md#more-tables) it reads.

## A new platform

1. Add its name to `PLATFORMS` in `src/pynsv/collectors/__init__.py`.
2. Create `src/pynsv/collectors/<platform>.py` with one collector per feature.
3. Add the Scrapli definition name to `_DEFINITIONS` in
   `src/pynsv/transport/ssh.py`.
4. Add golden cases for the usual six features. The others can follow.
5. Add the platform to the table in the README, marked unverified until someone
   has run it against a real device.

## A new feature model

Open an issue first. A model is a promise that the same state looks the same on
every platform, so it needs agreement on field names and on what to do where
platforms disagree. `docs/models.md` records the decisions made so far.

## Changing what a model stores

Adding, moving or renaming a field, or changing how entries are keyed, changes
what a saved snapshot looks like. So does filling in a field that a platform
used to leave empty. Raise the model's `schema_version` in the same change. `pynsv diff` uses it to tell a baseline saved by an older release from a
change on the network, and reports the first as one line. Then regenerate the
expected results, say what changed in `CHANGELOG.md`, and update the field table
in `docs/models.md`.
