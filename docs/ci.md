# In a pipeline

One command reads the devices, compares them with a baseline and writes reports
a CI system can show:

```bash
pynsv check --testbed testbed.yaml --baseline baseline.json \
  --report pynsv.xml --report pynsv.html
```

It reads what the baseline holds, so there is no list of features to keep up to
date. It reads ten devices at a time; `--workers` changes that. This page needs
pyNSV 0.4.0 or newer.

To see it without a network, run it on the recorded example, from a clone of
the repository:

```bash
cd examples/prepost
uv run pynsv check --testbed testbed.yaml --baseline baseline.json \
  --replay recordings/after --report pynsv.html
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything in the baseline was read, and nothing changed. |
| 1 | Something changed. |
| 2 | No change was found, but part of the check is missing: a device didn't answer, a table couldn't be read, or a device is in only one of the two files. pyNSV also exits with 2 when it can't start, for example because a file isn't there. |

A CI system takes both 1 and 2 as a failed job. Leave it that way: a device that
didn't answer hasn't passed. On NX-OS, a feature that somebody switched off is
"not supported" from then on, and that is a 2 as well.

`pynsv diff` has the same exit codes and report options, for two snapshots you
already have.

## Reports

`--report` can be given more than once. The end of the file name picks the kind.

| Name | What it is |
|---|---|
| `.xml` | JUnit, with one test for each device and feature. A change is a failure, and something that couldn't be read is an error. |
| `.html` | One page with nothing to load, to keep as an artifact or send to somebody. |
| `.md` | Markdown, for a job summary, a merge request or a ticket. |
| `.json` | Everything, for a script. The other kinds shorten a very long list and say so. |
| `.txt` | What the command prints. |

`--format markdown` prints that kind instead of text. The other names are
`junit`, `html`, `json` and `text`.

Reports hold interface names, addresses, neighbours and descriptions. On a
public project, limit who can download them.

## What the job needs

- **The testbed and the baseline** in the repository. Take the baseline while the
  network is as it should be:
  `pynsv learn --testbed testbed.yaml -o baseline.json`.
- **A runner that reaches the devices.** Hosted runners don't, so use one of your
  own.
- **The `ssh` program**, which slim Python images leave out, and pyNSV with its `ssh`
  extra. If the baseline holds Genie output, add the `genie` extra too.
- **The login** in `PYNSV_USERNAME` and `PYNSV_PASSWORD`, kept as masked variables
  or secrets.
- **The devices' SSH keys.** pyNSV remembers a key the first time it sees it, which
  protects nothing in a container that starts empty every time. Collect the keys
  once, compare them with the devices, commit the file, and set
  `check_host_key: strict` on each device in the testbed. pyNSV then refuses to
  log in to anything else.

This collects the keys:

```bash
ssh-keyscan 192.0.2.11 192.0.2.12 > known_hosts
```

## GitLab

```yaml
network-check:
  image: python:3.13-slim
  tags: [lab]                   # a runner that reaches the devices
  before_script:
    - apt-get update -qq && apt-get install -y -qq openssh-client
    - cp known_hosts /etc/ssh/ssh_known_hosts
    - pip install -q "pynsv[ssh]"
  script:
    - pynsv check --testbed testbed.yaml --baseline baseline.json
      --report pynsv.xml --report pynsv.html
  artifacts:
    when: always                # a failed check is the one you want to read
    access: developer
    expose_as: Network check
    paths: [pynsv.html]
    reports:
      junit: pynsv.xml
```

Add the login under Settings > CI/CD > Variables. The pipeline's Tests tab lists
every device and feature, and a merge request shows the ones that failed with a
link to the page. Add a pipeline schedule to run it every morning.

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
      - run: |
          apt-get update -qq && apt-get install -y -qq openssh-client
          cp known_hosts /etc/ssh/ssh_known_hosts
          pip install -q "pynsv[ssh]"
      - run: >-
          pynsv check --testbed testbed.yaml --baseline baseline.json
          --report pynsv.html --format markdown >> "$GITHUB_STEP_SUMMARY"
        env:
          PYNSV_USERNAME: ${{ secrets.PYNSV_USERNAME }}
          PYNSV_PASSWORD: ${{ secrets.PYNSV_PASSWORD }}
      - uses: actions/upload-artifact@v7
        if: always()
        with:
          name: network-check
          path: pynsv.html
```

GitHub doesn't show JUnit files, so this prints the Markdown report into the job
summary. Keep the repository private: on a public one, a pull request could run
code on your own runner.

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
                    --report pynsv.xml --report pynsv.html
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

Put the devices' keys in the agent's own `~/.ssh/known_hosts`. Jenkins blocks the
styles of an archived page unless its content security policy is changed. The
page reads fine without them.

## Keeping the baseline current

When a change is meant to stay, commit a new baseline. `--save` keeps what a check
read, so the new one can be the state you just looked at:

```bash
pynsv check --testbed testbed.yaml --baseline baseline.json --save baseline.new.json
```

A device that didn't answer is missing from the new file too, and every check
says so until you take another.

## Rules of your own

A baseline says "the same as last time". For "every BGP session is up", write a
[test](writing-tests.md) and let pytest make the report:

```bash
pytest --testbed testbed.yaml --junitxml pynsv.xml
```
