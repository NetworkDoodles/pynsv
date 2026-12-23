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
`learn` fixture and `netplumb parse` find it through the registry.

## A new feature on an existing platform

1. Pick the command. Prefer structured output.
2. Capture real output into `tests/golden/<platform>/<feature>/basic/input.txt`.
3. Write the function in `src/netplumb/collectors/<platform>.py`, returning the
   feature's model from `netplumb.models`.
4. Generate and read `expected.json` (see CONTRIBUTING.md).
5. Add a second case that covers an edge: no entries, one entry (NX-OS and
   Junos change shape), more than one VRF.

`tests/test_golden.py` fails until every platform and feature pair has two cases.

## A new platform

1. Add its name to `PLATFORMS` in `src/netplumb/collectors/__init__.py`.
2. Create `src/netplumb/collectors/<platform>.py` with one collector per feature.
3. Add the Scrapli definition name to `_DEFINITIONS` in
   `src/netplumb/transport/ssh.py`.
4. Add golden cases for all five features.
5. Add the platform to the table in the README, marked unverified until someone
   has run it against a real device.

## A new feature model

Open an issue first. A model is a promise that the same state looks the same on
every platform, so it needs agreement on field names and on what to do where
platforms disagree. `docs/models.md` records the decisions made so far.
