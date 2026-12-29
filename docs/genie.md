# Genie parsers

pyNSV has its own collectors for fourteen tables. For everything else, Cisco's
Genie parser library has parsers for several thousand show commands, and pyNSV
can run them.

```bash
pip install "pynsv[genie]"
```

That installs `genie.libs.parser`, which is Apache-2.0 and pure Python. It does
not install pyATS or the rest of Genie.

## Using it

Saved output:

```python
from pynsv import genie

genie.parse("iosxe", "show version", text)["version"]["version"]     # '17.18.2'
```

```bash
pynsv genie --platform iosxe --command "show ip interface brief" saved.txt
pynsv genie --platform nxos --list            # every command Genie can parse
```

In a test, `genie` sends the command over the device's connection and parses
the reply. It works with `--record` and `--replay` like `learn` does.

```python
def test_running_the_approved_release(device, genie):
    if device.platform == "iosxe":
        assert genie(device, "show version")["version"]["version"] == "17.18.2"
```

## In snapshots

`pynsv learn` can keep Genie's parse of extra commands next to the six
features, and `pynsv diff` then compares them too:

```bash
pynsv learn --testbed lab.yaml --genie "show version" --genie "show vrf" -o before.json
# ... make the change ...
pynsv learn --testbed lab.yaml --genie "show version" --genie "show vrf" -o after.json
pynsv diff before.json after.json
```

Genie marks some keys in each parser as changing on a healthy device (uptimes,
dead timers, message counts). Those are stored in the snapshot and left out of
the diff unless you pass `--include-volatile`. A device Genie has no parser
for is listed as not supported for that command, and a command with nothing to
report is an empty table.

## What to know

- **The result is Genie's dict, not a pyNSV model.** Its shape differs per
  platform and per command, so a test written against it is tied to one
  platform. A diff only ever compares a device with itself, so that works.
- **Commands must be spelled out.** `show version`, not `sh ver`.
- **Platforms.** `iosxe` looks in Genie's `iosxe` parsers, then `ios`. `nxos`,
  `iosxr`, `asa` and `junos` map straight across. Genie has no Arista parsers, so `eos` has
  none. Any other Genie OS name (`ios`, `linux`, ...) works with `genie.parse`
  and `pynsv genie`.
- **Hardware-specific parsers.** Where Genie has one for a model, pass
  `variant=("cat9k", "c9500")` to `genie.parse`. Without it you get the OS-wide
  parser.
- **Still read-only.** A parser that wants a second command gets it through the
  same connection, which refuses anything that isn't a show command. With saved
  output and no device, that parser raises `GenieNeedsDevice`.

## How it works without pyATS

Genie's parser modules import a base class, schema markers and a table reader
from packages that only ship compiled. pyNSV supplies its own versions of those
three, written from how the parsers use them, in `src/pynsv/genie/`. Anything
else a parser reaches for in pyATS raises `GenieNeedsCore`, so a parser that
can't run says so and never returns a wrong answer quietly.

If pyATS and Genie are installed, pyNSV uses the real ones and none of this
applies.

## How well it matches

Genie's repository carries its own test cases: device output and the dict each
parser should return. Running those for `iosxe`, `nxos`, `junos`, `iosxr` and
`ios` through pyNSV, with `genie.libs.parser` 26.11 and no pyATS installed:

| Result | Cases |
|---|---|
| Same dict as Genie expects | 8,004 |
| Parser needs pyATS (`GenieNeedsCore`) | 22 |
| Parser fails on its own (the class defines no command) | 1 |
| Different dict | 0 |

Another 105 of Genie's cases can't be run: 102 are for a parser class the 26.11
package doesn't contain, and 3 case files don't load. The parsers that need
pyATS are ones that drive an interactive session (`sendline`, a bash console)
and can't work from a single command's output.

The schema check was compared with Genie's own as well. For 3,455 parsers, each
expected result was damaged in up to ten ways (a key removed, an unknown key
added, a value of the wrong type, a branch replaced by text) and given to both
checkers. They accepted or refused the same 48,621 results, with no exceptions.
The error class differs in about 3% of the refusals.
