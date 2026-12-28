"""What the docs show is what pyNSV takes, and what it says."""
import re
import shlex
from pathlib import Path

import pytest

from pynsv.cli import _parser, main

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
COMMAND = re.compile(r"\bpynsv ((?:check|diff|learn|parse|genie|collectors|flow|rules)\b.*)")
FIREWALLS = (ROOT / "docs" / "firewalls.md").read_text(encoding="utf-8")
SHOWN = re.findall(r"pynsv ((?:flow|rules) [^\n]+)\n```\n\n```(?:text)?\n(.+?)```",
                   FIREWALLS + (ROOT / "README.md").read_text(encoding="utf-8"), re.S)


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


@pytest.mark.parametrize("words, shown", SHOWN, ids=[words for words, _ in SHOWN])
def test_the_firewall_examples_say_what_the_docs_show(words, shown, monkeypatch, capsys):
    monkeypatch.chdir(ROOT / "examples" / "firewall")
    main(shlex.split(words))
    assert capsys.readouterr().out == shown


def test_the_firewall_test_in_the_docs_passes(pytester, monkeypatch):
    example, = re.findall(r"```python\n(.+?)```", FIREWALLS, re.S)
    pytester.makepyfile(example)
    config = ROOT / "examples" / "firewall" / "edge.cfg"
    (pytester.path / "edge.cfg").write_text(config.read_text())
    pytester.runpytest("-p", "no:cacheprovider").assert_outcomes(passed=3)
