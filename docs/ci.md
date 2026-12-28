# In a pipeline

One command reads the devices, compares them with a baseline and writes reports
a CI system can show. It can also hold them against your own
[checks](checks.md), with or without a baseline:

```bash
pynsv check --testbed testbed.yaml --baseline baseline.json \
  --known-hosts known_hosts --report pynsv.xml --report pynsv.html
```

[GitLab](#gitlab) has a component for it and [GitHub](#github-actions) an action,
so there it takes a few lines. This page needs pyNSV 0.5.0 or newer.

It reads what the baseline holds and what the checks are about, so there is no list
of features to keep up to date. It reads ten devices at a time; `--workers` changes
that.

To see it without a network, run it on the recorded example, from a clone of
the repository:

```bash
cd examples/prepost
uv run pynsv check --testbed testbed.yaml --baseline baseline.json \
  --replay recordings/after --report pynsv.html
```

## Getting ready

Take a baseline while the network is as it should be, from a machine that reaches
the devices:

```bash
pynsv learn --testbed testbed.yaml --known-hosts known_hosts -o baseline.json
```

1. **Compare the SSH keys with the devices.** `--known-hosts` collected them in a
   file, and `ssh-keygen -lf known_hosts` prints their fingerprints. From then on
   the check logs in only to a device whose key is in that file. Without it, a
   container that starts empty every time would trust whatever answers.
2. **Commit the testbed, the baseline and the keys** to a private repository. The
   login isn't in them, but addresses and neighbours are.
3. **Store the login** in `PYNSV_USERNAME` and `PYNSV_PASSWORD`, as masked variables
   or secrets.
4. **Have a runner that reaches the devices.** Hosted runners don't, so use one of
   your own.

## GitLab

```yaml
include:
  - component: gitlab.com/networkdoodles/pynsv/check@v0.5.0
    inputs:
      tags: [lab]                 # a runner that reaches the devices
```

This adds a job named `network-check`. The login goes under Settings > CI/CD >
Variables. The pipeline's Tests tab lists every device and feature, and every check
of your own. A merge request shows the ones that failed, with a link to the page.

Set anything else on the job by its name. This runs it from a pipeline schedule
and at no other time:

```yaml
network-check:
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
```

For a second site, include the component again with another `name`.

A GitLab server of your own can't use components from gitlab.com. Include the
file instead, with the same inputs:

```yaml
include:
  - remote: https://gitlab.com/networkdoodles/pynsv/-/raw/v0.5.0/templates/check.yml
    inputs:
      tags: [lab]
```

If that server can't reach the internet, put a copy of the file in your project and
include it with `local`. Point `package` at a pyNSV it can install.

## GitHub Actions

```yaml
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
      - uses: NetworkDoodles/pynsv@v0.5.0
        env:
          PYNSV_USERNAME: ${{ secrets.PYNSV_USERNAME }}
          PYNSV_PASSWORD: ${{ secrets.PYNSV_PASSWORD }}
```

The job summary shows what changed or failed, and the page is kept as an artifact.
A later step finds the page at the action's `report` output. Without `container`, the
runner itself needs Python 3.11 or newer.

Keep the repository private: on a public one, a pull request could run code on
your own runner.

## Inputs

The component takes these under `inputs`, the action under `with`. All of them can
be left out.

| Input | Default | For | What it is |
|---|---|---|---|
| `testbed` | `testbed.yaml` | both | The devices to read. |
| `baseline` | `baseline.json` | both | What they are compared with. With `""`, nothing. |
| `checks` | none | both | A file of [checks](checks.md), or a folder of them. |
| `known-hosts` | `known_hosts` | both | The file with the devices' SSH keys. With `""`, the testbed's `check_host_key` applies. |
| `args` | none | both | More options for `pynsv check`, such as `--workers 4`. |
| `package` | the same release | both | What pip installs. A baseline with Genie output needs `pynsv[ssh,genie]==0.5.0`. |
| `tags` | none | GitLab | The tags of a runner that reaches the devices. Set them here: default tags of the pipeline don't reach this job. |
| `image` | `python:3.13-slim` | GitLab | An image with Python 3.11 or newer. |
| `stage` | `test` | GitLab | The stage the job runs in. |
| `name` | `network-check` | GitLab | The name of the job. |
| `artifact` | `network-check` | GitHub | The name of the artifact that keeps the page. With `""`, none is kept. |

To write the job yourself, start from the
[one the component adds](https://gitlab.com/networkdoodles/pynsv/-/blob/main/templates/check.yml).

## Jenkins

```groovy
stage('Network check') {
    agent { label 'lab' }             // an agent that reaches the devices and has ssh
    steps {
        withCredentials([usernamePassword(credentialsId: 'network',
                usernameVariable: 'PYNSV_USERNAME', passwordVariable: 'PYNSV_PASSWORD')]) {
            sh '''
                python3 -m venv .venv && .venv/bin/pip install -q "pynsv[ssh]"
                .venv/bin/pynsv check --testbed testbed.yaml --baseline baseline.json \
                    --known-hosts known_hosts --report pynsv.xml --report pynsv.html
            '''
        }
    }
    post {
        always {
            junit 'pynsv.xml'
            archiveArtifacts 'pynsv.html'
        }
    }
}
```

Jenkins blocks the styles of an archived page unless its content security policy
is changed. The page reads fine without them.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything was read, nothing changed since the baseline, and every check passed. |
| 1 | Something changed, or a check failed. |
| 2 | Nothing was found to be wrong, but part of the answer is missing: a device didn't answer, a table couldn't be read, or a device is in only one of the two files. pyNSV also exits with 2 when it can't start, for example because a file isn't there. |

A CI system takes both 1 and 2 as a failed job. Leave it that way: a device that
didn't answer hasn't passed. On NX-OS, a feature that somebody switched off is
"not supported" from then on, and that is a 2 as well.

`pynsv diff` has the same exit codes and report options, for two snapshots you
already have.

## Reports

`--report` can be given more than once. The end of the file name picks the kind.

| Name | What it is |
|---|---|
| `.xml` | JUnit, with one test for each device and feature, and one for each check on each device. A change or a failed check is a failure, and something that couldn't be read is an error. |
| `.html` | One page with nothing to load, to keep as an artifact or send to somebody. |
| `.md` | Markdown, for a job summary, a merge request or a ticket. |
| `.json` | Everything, for a script. The other kinds shorten a very long list and say so. |
| `.txt` | What the command prints. |

`--format markdown` prints that kind instead of text. The other names are
`junit`, `html`, `json` and `text`.

Reports hold interface names, addresses, neighbours and descriptions. On a
public project, limit who can download them.

## Keeping the baseline current

When a change is meant to stay, commit a new baseline. `--save` keeps what a check
read, so the new one can be the state you just looked at:

```bash
pynsv check --testbed testbed.yaml --baseline baseline.json --save baseline.new.json
```

A device that didn't answer is missing from the new file too, and every check
says so until you take another.

## Checks of your own

A baseline says "the same as last time". For "every BGP session is up", write
[checks in YAML](checks.md). They go in the same report:

```yaml
include:
  - component: gitlab.com/networkdoodles/pynsv/check@v0.5.0
    inputs:
      tags: [lab]
      checks: checks.yaml
```

With `baseline: ""` as well, the job makes your checks and compares nothing.

For a rule that needs more than YAML, write a [test](writing-tests.md) and let pytest
make the report:

```bash
pytest --testbed testbed.yaml --junitxml pynsv.xml
```
