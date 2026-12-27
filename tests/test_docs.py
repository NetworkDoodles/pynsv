"""Every pynsv command in a code block of the docs is one the command line takes."""
import re
import shlex
from pathlib import Path

import pytest

from pynsv.cli import _parser

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
COMMAND = re.compile(r"\bpynsv ((?:check|diff|learn|parse|genie|collectors)\b.*)")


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


def test_the_guide_shows_the_check_for_each_ci_system():
    page = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
    assert page.count("pynsv check --testbed testbed.yaml --baseline baseline.json") >= 5
