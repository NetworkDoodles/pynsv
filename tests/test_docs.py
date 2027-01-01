"""What the docs show is what pyNSV takes, and what it says."""
import re
import shlex
from pathlib import Path

import pytest

from pynsv import checks
from pynsv.cli import _parser, main

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
COMMAND = re.compile(
    r"\bpynsv ((?:check|diff|learn|parse|genie|collectors|flow|rules|trace|paths|vault|serve)\b.*)")
FIREWALLS = (ROOT / "docs" / "firewalls.md").read_text(encoding="utf-8")
# A command on the examples in a folder, and what the page says it prints.
SHOWN = [(folder, *found) for folder, named in (
    ("firewall", r"(?:flow|rules)"), ("paths", r"(?:trace|paths|check[^\n]+ --snapshot after)"))
    for found in re.findall(
        rf"pynsv ({named}[^\n]+)\n```\n\n(?:[^`]+?\n\n)?```(?:text)?\n(.+?)```",
        "".join(page.read_text(encoding="utf-8") for page in PAGES), re.S)]


CHECKS = (ROOT / "docs" / "checks.md").read_text(encoding="utf-8")
LISTED = [text for page in PAGES
          for text in re.findall(r"```yaml\n(checks:\n.+?)```", page.read_text("utf-8"), re.S)]
# A file of checks, the command that runs it, and what that printed after the change.
MADE = [re.search(r"```yaml\n(checks:\n.+?)```\n\n"
                  r"```bash\n(pynsv check [^\n]+)\n```\n.*?```\n(.+?)```", page, re.S)
        for page in (CHECKS, (ROOT / "README.md").read_text(encoding="utf-8"))]


def commands():
    found = []
    for page in PAGES:
        text = page.read_text(encoding="utf-8").replace("\\\n", " ")
        for block in re.findall(r"^ *```\w*\n(.*?)^ *```", text, re.S | re.M):
            for words in COMMAND.findall(block):
                words = shlex.split(words, comments=True)
                ends = [n for n, word in enumerate(words) if word in (">", ">>", "|", "&&", "<")]
                words = words[:min(ends, default=len(words))]
                found.append(pytest.param(words, id=f"{page.name}: {' '.join(words)[:60]}"))
    return found


@pytest.mark.parametrize("words", commands())
def test_a_command_in_the_docs_is_one_that_exists(words):
    assert _parser().parse_args(words).command == words[0]


@pytest.mark.parametrize("folder, words, shown", SHOWN, ids=[words for _, words, _ in SHOWN])
def test_the_examples_say_what_the_docs_show(folder, words, shown, monkeypatch, capsys):
    monkeypatch.chdir(ROOT / "examples" / folder)
    main(shlex.split(words))
    assert capsys.readouterr().out == shown


def test_the_firewall_test_in_the_docs_passes(pytester, monkeypatch):
    example, = re.findall(r"```python\n(.+?)```", FIREWALLS, re.S)
    pytester.makepyfile(example)
    config = ROOT / "examples" / "firewall" / "edge.cfg"
    (pytester.path / "edge.cfg").write_text(config.read_text())
    pytester.runpytest("-p", "no:cacheprovider").assert_outcomes(passed=3)


@pytest.mark.parametrize("text", LISTED, ids=range(len(LISTED)))
def test_the_checks_in_the_docs_can_be_read(text, tmp_path):
    (tmp_path / "checks.yaml").write_text(text)
    assert checks.load(tmp_path / "checks.yaml")


@pytest.mark.parametrize("found", MADE, ids=["checks.md", "README.md"])
def test_the_checks_say_what_the_docs_show(found, tmp_path, monkeypatch, capsys):
    text, command, shown = found.groups()
    example = ROOT / "examples" / "prepost"
    (tmp_path / "checks.yaml").write_text(text)
    (tmp_path / "testbed.yaml").write_text((example / "testbed.yaml").read_text())
    monkeypatch.chdir(tmp_path)
    assert main([*shlex.split(command)[1:], "--replay", str(example / "recordings/after")]) == 1
    assert capsys.readouterr().out == shown


@pytest.mark.parametrize("folder", ["prepost", "paths"])
def test_the_docs_show_the_example_checks_as_they_are(folder):
    example = (ROOT / "examples" / folder / "checks.yaml").read_text(encoding="utf-8")
    assert example[example.index("checks:\n"):] in LISTED


def test_the_mistakes_in_the_docs_read_like_that(tmp_path):
    (tmp_path / "checks.yaml").write_text("""checks:
  - name: sessions
    bgp:
      every:
        stat: established
  - name: way out
    routes:
      0.0.0.0/0: present
      10.0.0.1/24: present
""")
    with pytest.raises(checks.CheckError) as exc:
        checks.load(tmp_path / "checks.yaml")
    assert f"```\npynsv: {exc.value}\n```" in CHECKS
