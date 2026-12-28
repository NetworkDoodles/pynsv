"""The GitLab component and the GitHub action: what they run, and what the docs say of them."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from pynsv import __version__

ROOT = Path(__file__).parent.parent
GUIDE = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
COMPONENT = (ROOT / "templates" / "check.yml").read_text(encoding="utf-8")
SPEC, JOB = yaml.safe_load_all(COMPONENT)
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
INPUTS = {"gitlab": SPEC["spec"]["inputs"], "github": ACTION["inputs"]}


def filled_in(text, system, given):
    values = {name: declared["default"] for name, declared in INPUTS[system].items()} | given
    return re.sub(r"\$(?:\[\[|\{\{) inputs\.([\w-]+) (?:\]\]|\}\})",
                  lambda found: str(values[found[1]]), text)


@pytest.fixture(params=["gitlab", "github"])
def run(request, tmp_path, monkeypatch):
    """Run the job on the recorded example, in a venv that is there at once: this pyNSV's own."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, script in {
        "ssh": "exit 255",
        "pip": f'for last; do :; done; echo "$last" > {tmp_path}/installed',
        "python3": f'mkdir -p "$3/bin" && ln -sf {bin_}/pip "$3/bin/pip" && '
                   f'ln -sf {Path(sys.executable).with_name("pynsv")} "$3/bin/pynsv"',
    }.items():
        (bin_ / name).write_text(f"#!/bin/sh\n{script}\n")
        (bin_ / name).chmod(0o755)
    shutil.copytree(ROOT / "examples" / "prepost", tmp_path / "repo")
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    for name, value in {"GITHUB_OUTPUT": "output", "GITHUB_STEP_SUMMARY": "summary",
                        "GITHUB_ACTION_PATH": "action", "RUNNER_TEMP": ""}.items():
        monkeypatch.setenv(name, str(tmp_path / value))

    def _run(**given):
        given = {name.replace("_", "-"): value for name, value in given.items()}
        if request.param == "gitlab":
            (job,) = JOB.values()
            script = filled_in("\n".join(job["before_script"] + job["script"]), "gitlab", given)
        else:
            step = ACTION["runs"]["steps"][0]
            script = step["run"]
            for name, value in step["env"].items():
                monkeypatch.setenv(name, filled_in(value, "github", given))
        done = subprocess.run(["sh", "-e", "-c", script], cwd=tmp_path / "repo",
                              capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout + done.stderr
    _run.system, _run.at = request.param, tmp_path
    return _run


@pytest.mark.parametrize(("recording", "code", "says"), [
    ("before", 0, "No changes"), ("after", 1, "5 changes"),
])
def test_the_job_ends_like_the_check_and_leaves_a_report(run, recording, code, says):
    ended, printed = run(args=f"--replay recordings/{recording}")
    assert (ended, says in printed) == (code, True)
    if run.system == "gitlab":
        page = run.at / "repo" / "pynsv.html"
        assert (run.at / "repo" / "pynsv.xml").exists()
    else:
        page = Path((run.at / "output").read_text().removeprefix("report=").strip())
        assert says in (run.at / "summary").read_text()
    assert says in page.read_text(encoding="utf-8")
    ours = f"{run.at}/action[ssh]"
    assert (run.at / "installed").read_text().strip() == (
        ours if run.system == "github" else INPUTS["gitlab"]["package"]["default"])


@pytest.mark.parametrize(("recording", "baseline", "code", "says"), [
    ("before", "", 0, "All 4 checks passed"), ("after", "", 1, "2 of 4 checks failed"),
    ("after", "baseline.json", 1, "2 of 4 checks failed, 5 changes on 2 devices"),
])
def test_the_job_makes_your_own_checks(run, recording, baseline, code, says):
    ended, printed = run(checks="checks.yaml", baseline=baseline,
                         args=f"--replay recordings/{recording}")
    assert (ended, says.split(",")[0] in printed) == (code, True)
    page = (run.at / "repo" / "pynsv.html" if run.system == "gitlab" else
            Path((run.at / "output").read_text().removeprefix("report=").strip()))
    assert f"<h1>{says}</h1>" in page.read_text(encoding="utf-8")


def test_a_job_with_nothing_to_go_by_fails(run):
    ended, printed = run(baseline="")
    assert (ended, "--baseline, --checks or both" in printed) == (2, True)


def test_a_check_that_could_not_start_leaves_no_report(run):
    assert run(baseline="missing.json", package="pynsv[ssh,genie]")[0] == 2
    assert (run.at / "installed").read_text().strip() == "pynsv[ssh,genie]"
    assert not list(run.at.glob("**/pynsv.html"))
    assert not (run.at / "output").exists()


def test_only_devices_whose_key_is_in_the_file_unless_told_otherwise(run, monkeypatch):
    monkeypatch.setenv("PYNSV_USERNAME", "ci")
    monkeypatch.setenv("PYNSV_PASSWORD", "ci")
    ended, printed = run()
    assert (ended, "no file 'known_hosts'" in printed) == (2, True)
    ended, printed = run(known_hosts="")
    assert (ended, "could not connect" in printed) == (2, True)
    assert "session.Session" not in printed     # Scrapli's own words for it stay out of the log


def test_both_take_the_same_inputs():
    gitlab, github = INPUTS["gitlab"], INPUTS["github"]
    shared = gitlab.keys() & github.keys()
    assert shared == {"testbed", "baseline", "checks", "known-hosts", "args", "package"}
    for name in shared - {"package"}:
        assert gitlab[name] == github[name]


def test_every_input_is_used():
    used = {"gitlab": COMPONENT, "github": (ROOT / "action.yml").read_text(encoding="utf-8")}
    for system, inputs in INPUTS.items():
        for name in inputs:
            assert re.search(rf"\binputs\.{name}\b", used[system]), f"{system}: {name}"


def test_the_guide_lists_every_input_with_its_default():
    rows = re.findall(r"^\| `([\w-]+)` \| (.+?) \| (\w+) \|", GUIDE, re.MULTILINE)
    listed: dict[str, dict[str, str]] = {"gitlab": {}, "github": {}}
    for name, default, where in rows:
        for system in ("gitlab", "github") if where == "both" else (where.lower(),):
            listed[system][name] = default
    for system, inputs in INPUTS.items():
        assert listed[system] == {
            name: "the same release" if name == "package"
            else f"`{declared['default']}`" if declared["default"] else "none"
            for name, declared in inputs.items()}


def test_the_examples_use_what_is_there():
    seen = []
    for block in re.findall(r"```yaml\n(.+?)```", README + GUIDE, re.DOTALL):
        for found in re.finditer(r"^( *)- (component|remote|uses): (\S+)", block, re.MULTILINE):
            _, kind, what = found.groups()
            if "pynsv" not in what.lower():
                continue
            seen.append(kind)
            steps = yaml.safe_load(block)
            steps = steps["include"] if kind != "uses" else (
                steps if isinstance(steps, list) else steps["jobs"]["check"]["steps"])
            step = next(step for step in steps if step.get(kind) == what)
            given = step.get("with" if kind == "uses" else "inputs", {})
            assert given.keys() <= INPUTS["github" if kind == "uses" else "gitlab"].keys()
            if kind == "remote":
                assert (ROOT / what.split("/raw/")[1].split("/", 1)[1]).exists()
    assert sorted(seen) == ["component"] * 3 + ["remote", "uses", "uses"]


def test_one_release_is_named_everywhere():
    """What the component installs, and what the docs say to use. A release moves them all."""
    named = re.findall(r"(?:pynsv(?:\[[\w,]+\])?==|pynsv(?:/check)?@v|/pynsv/-/raw/v)(\d[\d.]*\d)",
                       COMPONENT + README + GUIDE)
    assert len(named) == 8 and len(set(named)) == 1, named
    if "dev" not in __version__:
        assert set(named) == {__version__}
