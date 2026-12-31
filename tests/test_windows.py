"""What would only go wrong on Windows, looked for everywhere."""
import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

import pynsv

SOURCE = Path(pynsv.__file__).parent


def _text_calls(tree):
    """Calls that read or write text, and whether they say how it is encoded."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "attr", getattr(node.func, "id", ""))
        named = {word.arg for word in node.keywords}
        if name == "read_text":
            yield node.lineno, bool(node.args) or "encoding" in named
        elif name == "write_text":
            yield node.lineno, len(node.args) > 1 or "encoding" in named
        elif name in ("open", "fdopen") and (named or any(
                isinstance(arg, ast.Constant) and str(arg.value).strip("+") in {
                    "r", "w", "a", "x", "rt", "wt"} for arg in node.args)):
            known = {"encoding", "timeout", "force", "new"}     # not all of them are files
            yield node.lineno, bool(known & named)


def test_every_file_is_utf_8_whatever_the_computer_prefers():
    # Without a word on it, Python on Windows takes the old character set of the country.
    left = [f"{path.relative_to(SOURCE)}:{line}" for path in SOURCE.rglob("*.py")
            for line, said in _text_calls(ast.parse(path.read_text(encoding="utf-8")))
            if not said]
    assert left == []


@pytest.mark.parametrize("module", ["fcntl", "termios", "pwd", "grp", "resource", "pty"])
def test_nothing_needs_a_module_windows_lacks(module):
    for path in SOURCE.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                 for alias in node.names}
        assert module not in found, path


def test_a_character_the_console_lacks_does_not_stop_the_command(tmp_path):
    before, after = tmp_path / "a.json", tmp_path / "b.json"
    text = ('{"created": "2026-01-01T00:00:00+00:00", "pynsv_version": "0", "models": '
            '{"lldp": %d}, "devices": {"Zürich-Ωmega": {"platform": "eos", "features": {}}%s}}')
    version = pynsv.models.MODELS["lldp"].schema_version
    before.write_text(text % (version, ""), encoding="utf-8")
    after.write_text(text % (version, ', "Łódź": {"platform": "eos", "features": {}}'),
                     encoding="utf-8")
    done = subprocess.run([sys.executable, "-m", "pynsv.cli", "diff", str(before), str(after)],
                          capture_output=True, env={**os.environ, "PYTHONIOENCODING": "cp1252",
                                                    "PYTHONUTF8": "0"})
    assert done.returncode == 2, done.stderr
    assert b"Traceback" not in done.stderr
