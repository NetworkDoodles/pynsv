"""What it takes to run the same check elsewhere, filled in with the files of this folder."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .. import __version__
from .folder import SNAPSHOTS, Folder, Problem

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
             "Lets an MCP client read the devices and compare snapshots. Like the rest of pyNSV "
             "it is read-only.", "mcp.json", json.dumps({"mcpServers": {"pynsv": {
                 "command": "pynsv-mcp", "env": {
                     "PYNSV_TESTBED": str(folder.root / testbed),
                     "PYNSV_SNAPSHOT_DIR": str(folder.root / SNAPSHOTS),
                     "PYNSV_USERNAME": "...", "PYNSV_PASSWORD": "..."}}}}, indent=2) + "\n",
             ('Install the server where the client runs: pip install "pynsv[ssh,mcp]"',
              "Put the login in place of the dots, or leave the two lines out and set the "
              "variables where the client starts."),
             "mcp/", whole=False),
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
    path.write_text(link.text)
    if path.suffix == ".sh":
        path.chmod(0o755)
    return link.file


def there(folder: Folder, link: Link) -> bool:
    return (Path(folder.root) / link.file).exists()
