# Contributing

The most useful contribution is a golden case: real output from a device, and
what it should normalize to. You don't need to know the framework to add one.

## Add or fix a collector

Each case is a folder:

```
tests/golden/<platform>/<feature>/<case>/
    input.txt        what the device printed for the collector's command
    expected.json    the normalized model
    context.txt      only for a collector with a second command: its output
```

1. Run `pynsv collectors` to see the command each collector sends.
2. Save the device's output for that command as `input.txt` in a new case folder.
   Name the folder after what makes it different: `two_vrfs`, `no_neighbors`.
3. Run `PYNSV_UPDATE_GOLDEN=1 uv run pytest tests/test_golden.py` to write
   `expected.json`.
4. Read `expected.json`. If it is wrong, fix the collector in
   `src/pynsv/collectors/<platform>.py` and run step 3 again.
5. Run `uv run pytest`, `uv run ruff check .` and `uv run pyright`.

Output must come from a lab or from vendor documentation, never from a customer
or production network. Replace real hostnames, serial numbers and public
addresses before you commit; use the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) and RFC 1918 space.

See [docs/adding-a-collector.md](docs/adding-a-collector.md) for a new platform
or feature, and [docs/models.md](docs/models.md) for what each field means.

## Rules for collectors

- One `show` command per collector where the platform allows it, two at most.
  pyNSV refuses to send anything that isn't a `show` command.
- Prefer the device's structured output (`| json`, `| display json`) over text.
- Never return a default for something the device didn't say. Use `None`.
- If the output isn't in the expected shape, raise `ParseError`. An empty
  result must mean the device reported nothing, not that parsing gave up.

## Sign your work

Commits need a `Signed-off-by` line (`git commit -s`), which certifies the
[Developer Certificate of Origin](https://developercertificate.org/): you wrote
the change or have the right to submit it under the Apache-2.0 licence.
