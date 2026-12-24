# Genie parsers

pyNSV has its own collectors for five features. For everything else, Cisco's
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

## What to know

- **The result is Genie's dict, not a pyNSV model.** Its shape differs per
  platform and per command, so it can't be diffed across vendors and isn't part
  of `pynsv learn` snapshots.
- **Commands must be spelled out.** `show version`, not `sh ver`.
- **Platforms.** `iosxe` looks in Genie's `iosxe` parsers, then `ios`. `nxos`
  and `junos` map straight across. Genie has no Arista parsers, so `eos` has
  none. Any other Genie OS name (`iosxr`, `asa`, ...) works with `genie.parse`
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
| Same dict as Genie expects | 7,923 |
| Parser needs pyATS (`GenieNeedsCore`) | 22 |
| Different dict | 0 |

Another 187 of Genie's cases weren't run because the test's parser class
couldn't be located from Genie's command index or the case file couldn't be
read. The parsers that need pyATS are ones that drive an interactive session
(`sendline`, a bash console) and can't work from a single command's output.
