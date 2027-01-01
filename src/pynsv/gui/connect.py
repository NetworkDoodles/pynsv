"""What it takes to run the same check elsewhere, or to work with what holds the devices and the
changes, filled in with the files of this folder."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .. import __version__
from ..inventory import InventoryError
from .folder import FIREWALLS, SNAPSHOTS, Folder, Problem

RELEASE = re.sub(r"\.?dev\d*$", "", __version__)


@dataclass(frozen=True)
class Link:
    """One place pyNSV can be used from."""

    key: str
    name: str
    mark: str                   # two letters for its tile
    about: str
    file: str                   # what the text is for: a file in the repository, by its path
    text: str
    after: tuple[str, ...]      # what is left to do by hand
    page: str                   # of the documentation
    whole: bool = True          # the text is all of the file, so it can be written here
    source: str = ""            # the text is these lines of the testbed


def links(folder: Folder) -> list[Link]:
    testbed = folder.called(folder.testbed) if folder.testbed else "testbed.yaml"
    checks = folder.called(folder.checks[0]) if folder.checks else ""
    base = folder.called(folder.baseline)
    given = {"testbed": (testbed, "testbed.yaml"), "baseline": (base, "baseline.json"),
             "checks": (checks, "")}
    said = {name: value for name, (value, usual) in given.items() if value != usual}

    def lines(pad: str) -> str:
        return "".join(f"{pad}{name}: {json.dumps(value)}\n" for name, value in said.items())

    command = (f"pynsv check --testbed {testbed} --baseline {base}"
               + (f" --checks {checks}" if checks else "") + " --known-hosts known_hosts")
    keys = ("Collect the devices' SSH keys with pynsv learn --known-hosts known_hosts, compare "
            "them with the devices, and commit that file next to the baseline.")
    return [
        Link("gitlab", "GitLab CI", "GL",
             "A job in your pipeline. A merge request lists what changed or failed, with a link "
             "to the page.", ".gitlab-ci.yml", f"""\
include:
  - component: gitlab.com/networkdoodles/pynsv/check@v{RELEASE}
    inputs:
      tags: [lab]                 # a runner that reaches the devices
{lines("      ")}""",
             (keys, "Put PYNSV_USERNAME and PYNSV_PASSWORD under Settings > CI/CD > Variables, "
                    "masked.", "Set tags to a runner of yours that reaches the devices."),
             "ci/#gitlab"),
        Link("github", "GitHub Actions", "GH",
             "A workflow that runs every morning and on demand. The job summary shows what "
             "changed or failed.", ".github/workflows/network-check.yml", f"""\
name: Network check
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * *"
permissions:
  contents: read
jobs:
  check:
    runs-on: [self-hosted, lab]       # a runner that reaches the devices
    container: python:3.13-slim
    steps:
      - uses: actions/checkout@v7
      - uses: NetworkDoodles/pynsv@v{RELEASE}
{"        with:" + chr(10) + lines("          ") if said else ""}\
        env:
          PYNSV_USERNAME: ${{{{ secrets.PYNSV_USERNAME }}}}
          PYNSV_PASSWORD: ${{{{ secrets.PYNSV_PASSWORD }}}}
""",
             (keys, "Add PYNSV_USERNAME and PYNSV_PASSWORD as secrets of the repository, and "
                    "keep the repository private.",
              "Set runs-on to a runner of yours that reaches the devices."),
             "ci/#github-actions"),
        Link("jenkins", "Jenkins", "Je",
             "A stage in your pipeline, with the results as tests and the page as an artifact.",
             "Jenkinsfile", f"""\
stage('Network check') {{
    agent {{ label 'lab' }}             // an agent that reaches the devices and has ssh
    steps {{
        withCredentials([usernamePassword(credentialsId: 'network',
                usernameVariable: 'PYNSV_USERNAME', passwordVariable: 'PYNSV_PASSWORD')]) {{
            sh '''
                python3 -m venv .venv && .venv/bin/pip install -q "pynsv[ssh]=={RELEASE}"
                .venv/bin/{command} \\
                    --report pynsv.xml --report pynsv.html
            '''
        }}
    }}
    post {{
        always {{
            junit 'pynsv.xml'
            archiveArtifacts 'pynsv.html'
        }}
    }}
}}
""",
             (keys, "Store the login as a username and password credential with the ID "
                    "network."),
             "ci/#jenkins", whole=False),
        Link("cron", "Cron or any other scheduler", "Cr",
             "One command. It ends with 0 if all is well, 1 if something changed or failed and "
             "2 if not everything could be read.", "network-check.sh", f"""\
#!/bin/sh
# PYNSV_USERNAME and PYNSV_PASSWORD hold the login.
cd {_quoted(str(folder.root))} || exit 2
{command} --report report.html
""",
             (keys,), "ci/"),
        Link("mcp", "MCP client", "MC",
             "Lets an MCP client read the devices, compare snapshots, make your checks and ask "
             "what a firewall does. Like the rest of pyNSV it is read-only.", "mcp.json",
             json.dumps({"mcpServers": {"pynsv": {
                 "command": "pynsv-mcp", "env": {
                     "PYNSV_TESTBED": str(folder.root / testbed),
                     "PYNSV_SNAPSHOT_DIR": str(folder.root / SNAPSHOTS),
                     **({"PYNSV_CHECKS": str(folder.root / checks)} if checks else {}),
                     **({"PYNSV_FIREWALL_DIR": str(folder.root / FIREWALLS)}
                        if (folder.root / FIREWALLS).is_dir() else {}),
                     "PYNSV_USERNAME": "...", "PYNSV_PASSWORD": "..."}}}}, indent=2) + "\n",
             ('Install the server where the client runs: pip install "pynsv[ssh,mcp]"',
              "Put the login in place of the dots, or leave the two lines out and set the "
              "variables where the client starts."),
             "mcp/", whole=False),
        Link("ansible", "Ansible", "An",
             "A playbook that makes the same check, with the hosts and logins of your Ansible "
             "inventory.", "network-check.yml", f"""\
- name: Network check
  hosts: network                  # your network devices
  gather_facts: false
  tasks:
    - name: Nothing changed, and what must be true is true
      networkdoodles.pynsv.check:
        baseline: {json.dumps(base)}
{f"        checks: [{json.dumps(checks)}]{chr(10)}" if checks else ""}\
        reports: [report.html]
""",
             ("Install the collection: ansible-galaxy collection install "
              "\"git+https://gitlab.com/networkdoodles/pynsv.git#/ansible_collections/"
              f"networkdoodles/pynsv,v{RELEASE}\"",
              "Set hosts to your network devices. They need the same names in the Ansible "
              "inventory as in the baseline.",
              "To look before and after a change, put the change in this playbook too."),
             "ansible/"),
        *_sources(testbed),
    ]


def _sources(testbed: str) -> list[Link]:
    def link(key: str, name: str, mark: str, about: str, lines: str, *after: str,
             page: str) -> Link:
        return Link(key, name, mark, about, testbed if not testbed.endswith(".csv")
                    else "testbed.yaml", f"{key}:\n{lines}",
                    (f"Put these lines in the testbed, with the address of your {name}.", *after),
                    page, whole=False, source=key)

    start = "before you start pynsv gui"
    sent = ("To see results there too, install the plugin. Then open Compare and send them, or add "
            "--send to pynsv check. The token has to be allowed to add pyNSV results.")
    return [
        link("servicenow", "ServiceNow", "SN",
             "Puts what came out on a change: a work note, and the whole report attached. Can take "
             "the devices from the CMDB too.",
             "  url: https://example.service-now.com\n"
             "  # table: cmdb_ci_netgear      # to take the devices from there\n",
             "Set SERVICENOW_USERNAME and SERVICENOW_PASSWORD, or SERVICENOW_TOKEN to an API key, "
             f"{start}.",
             "Open Compare and choose Put it on a change. In a terminal, add --change CHG0030001 "
             "to pynsv check.", page="servicenow/"),
        link("solarwinds", "SolarWinds", "SW",
             "Takes the devices from the nodes in SolarWinds. pyNSV only reads from it.",
             "  url: https://orion.example.com\n"
             "  filters: {Vendor: [Cisco, Arista]}\n",
             f"Set SOLARWINDS_USERNAME and SOLARWINDS_PASSWORD {start}. An account that can only "
             "view nodes is enough.",
             "Look at the page Devices. It says which ones are left out, and why.",
             page="solarwinds/"),
        link("suzieq", "SuzieQ", "SQ",
             "Takes the devices that SuzieQ polls. pyNSV only reads from it.",
             "  url: https://suzieq.example.com:8000\n"
             "  filters: {namespace: ams}\n",
             f"Set SUZIEQ_TOKEN to the API_KEY in SuzieQ's settings, {start}.",
             "Look at the page Devices. It says which ones are left out, and why.",
             page="suzieq/"),
        link("infrahub", "Infrahub", "IH",
             "Takes the devices from Infrahub, from any branch. pyNSV only reads from it.",
             "  url: https://infrahub.example.com\n"
             "  filters: {status__value: active}\n",
             f"Set INFRAHUB_TOKEN to an API token {start}.",
             "If your schema isn't the one of OpsMill's library, say where the address and the "
             "platform are.",
             "Look at the page Devices. It says which ones are left out, and why.",
             page="infrahub/"),
        link("netbox", "NetBox", "NB",
             "Takes the devices from NetBox. With the plugin, the page of a device there shows "
             "what pyNSV found.",
             "  url: https://netbox.example.com\n"
             "  filters: {site: ams}\n",
             f"Set NETBOX_TOKEN {start}. A token that can only read is enough.", sent,
             page="netbox/"),
        link("nautobot", "Nautobot", "NA",
             "Takes the devices from Nautobot. With the plugin, the page of a device there shows "
             "what pyNSV found.",
             "  url: https://nautobot.example.com\n"
             "  filters: {location: ams}\n",
             f"Set NAUTOBOT_TOKEN {start}. A token that can only read is enough.", sent,
             page="netbox/"),
    ]


def _quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def add(folder: Folder, key: str) -> str:
    """Write the file of an integration into the folder. Returns its name."""
    link = next((one for one in links(folder) if one.key == key and one.whole), None)
    if link is None:
        raise Problem("There is no such file to add")
    path = folder.root / link.file
    if path.exists():
        raise Problem(f"There is a {link.file} in this folder already. Copy the text and add it "
                      "to that one.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(link.text, encoding="utf-8")
    if path.suffix == ".sh":
        path.chmod(0o755)
    return link.file


def there(folder: Folder) -> set[str]:
    """The ones that are in use here already."""
    try:
        named = folder.sources().keys()
    except InventoryError:      # the page about the devices says what is wrong with the file
        named = set()
    return {link.key for link in links(folder) if (
        link.source in named if link.source else (Path(folder.root) / link.file).exists())}
