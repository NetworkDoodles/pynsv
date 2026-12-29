# Arista's own tests

[ANTA](https://anta.arista.com/) is Arista's open-source test tool, with a catalogue of over 250
tests for EOS. pyNSV can run them for the Arista devices in your testbed, beside your own checks
for every vendor. This page needs pyNSV 0.5.0 or newer.

```bash
pip install "pynsv[anta]"
```

Name an ANTA catalog in a file of checks:

```yaml
checks:
  - name: ANTA
    devices: leaf*
    anta: anta.yaml

  - name: Every BGP session is up
    bgp:
      every: {state: established}
```

`anta.yaml` is a catalog [as ANTA takes it](https://anta.arista.com/stable/usage-inventory-catalog/),
so one you already have works as it is. Its place is given from the file of checks.

```yaml
anta.tests.system:
  - VerifyUptime:
      minimum: 86400
  - VerifyNTP:
anta.tests.interfaces:
  - VerifyInterfacesStatus:
      interfaces:
        - {name: Ethernet1, status: up}
        - {name: Ethernet2, status: up}
```

```bash
pynsv check --checks checks.yaml --testbed testbed.yaml
```

```text
passed  ANTA: VerifyUptime
passed  ANTA: VerifyNTP
failed  ANTA: VerifyInterfacesStatus (1 of 2 devices)
    leaf2  Interface: Ethernet2 - Status mismatch - Expected: up/up, Actual: down/down
```

Each test is a check of its own, so it has its own line in every kind of report.
[`examples/anta`](https://gitlab.com/networkdoodles/pynsv/-/tree/main/examples/anta) has this
with recordings, to try without a switch.

## What pyNSV does and what ANTA does

ANTA has the tests and judges the answers. pyNSV asks the device: with the testbed and the SSH
login it has for everything else, so eAPI can stay off. `--record` and `--replay` work too.

It still sends nothing but `show` commands. About ten of ANTA's tests want something else, and
those are "not checked": `VerifyReachability` and `VerifyDNSLookup`, the ones that write a
message to the switch's log, and the ones that look at its files.

A catalog can name tests you wrote yourself. ANTA imports the Python module they are in, so
use only catalogs you trust.

## Tags

A test in a catalog can have tags, and is then only for devices with one of them. pyNSV's
testbed has no tags, so the check says which ones its devices have:

```yaml
checks:
  - name: ANTA on the leaves
    devices: leaf*
    anta: {catalog: anta.yaml, tags: [leaf, dc1]}
```

As in ANTA, the name of a device is one of its tags. Tests for tags that none of the
devices has are left out, and `pynsv check` says how many.

## Results

| ANTA says | pyNSV says |
|---|---|
| success | passed |
| failure | failed, with ANTA's reasons |
| skipped | skipped: the test isn't for this device |
| error | not checked, with the reason. The exit code is 2, unless something failed. |

- The tests ask the device itself, so with `--snapshot` they are "not checked". `pynsv gui` makes
  them while it takes a snapshot, and keeps the results next to it.
- The tests on security advisories go by the version the switch reports. Some also need its
  exact hardware, which pyNSV doesn't pass on, and are "not checked".
- A command that this model of switch doesn't have makes some tests "not checked" here and
  "skipped" in ANTA. Over SSH the switch doesn't say which word it didn't know, and ANTA goes
  by that.
- The login needs privileged mode for tests that read the running config, as it does in ANTA.

This was compared with ANTA's own eAPI login on cEOS 4.37: 171 tests, and the same result for
all but seven. Six of those send something other than `show`, and one is for hardware that
cEOS doesn't have. Those seven were "not checked".
