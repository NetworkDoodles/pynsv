# Results in NetBox or Nautobot

A plugin for each shows what pyNSV found on the page of a device: which checks failed and why, what
changed since the baseline, and the results before that.

```bash
pynsv check --baseline before.json --checks checks.yaml --testbed testbed.yaml --send
```

`--send` gives the results to the NetBox or Nautobot that the testbed [takes its devices
from](netbox.md). The plugin only keeps and shows them. It never logs in to a device, and no
address or password is sent.

In NetBox:

[![The pyNSV tab of a device in NetBox: two failed checks and four changes](img/results-netbox.jpg)](img/results-netbox.jpg)

In Nautobot:

[![The pyNSV tab of the same device in Nautobot](img/results-nautobot.jpg)](img/results-nautobot.jpg)

## Install in NetBox

NetBox 4.7. The plugin is installed from the repository, into the Python environment of NetBox:

```bash
pip install "git+https://gitlab.com/networkdoodles/pynsv.git#subdirectory=plugins/netbox"
```

```python
# configuration.py
PLUGINS = ["netbox_pynsv"]
```

```bash
python manage.py migrate
```

Then restart NetBox and its worker.

## Install in Nautobot

Nautobot 3.3.

```bash
pip install "git+https://gitlab.com/networkdoodles/pynsv.git#subdirectory=plugins/nautobot"
```

```python
# nautobot_config.py
PLUGINS = ["nautobot_pynsv"]
```

```bash
nautobot-server post_upgrade
```

Then restart Nautobot and its worker.

## The token

The token of `pynsv check --send` needs these permissions:

| Object | Actions |
|---|---|
| Devices | view |
| Platforms and IP addresses | view |
| pyNSV results | add |

A permission can be limited to some devices, as with any other object. To see the results, people
need `view` on them. In NetBox, the tab of a device names its last result to everyone who may view
results at all.

## How many are kept

The last 20 results of each device. To change that:

```python
PLUGINS_CONFIG = {"netbox_pynsv": {"keep": 50}}       # or "nautobot_pynsv"
```

## From the browser

In [`pynsv gui`](gui.md), **Compare** has a button that sends the results, once you have seen what
each device gets.

## Good to know

- `--send` comes after the answer is printed. If it doesn't work, the exit code is 2, or 1 if a
  check failed.
- A name that no device has, or more than one, is named and left out.
- Of one device, the first 500 changes are sent. The [reports](ci.md) have them all.
- The results are also in the REST API, under `/api/plugins/pynsv/results/`, and can start an event
  rule in NetBox or a webhook in Nautobot.
