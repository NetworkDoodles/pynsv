import sys
from pathlib import Path

import pytest

from pynsv.inventory import Testbed, load_testbed

# Ansible doesn't run on Windows, and the CI job is a shell script.
collect_ignore = ["test_ansible.py", "test_ci.py"] if sys.platform == "win32" else []

EXAMPLE = Path(__file__).parent.parent / "examples" / "prepost"


@pytest.fixture
def example() -> Path:
    return EXAMPLE


@pytest.fixture
def example_testbed() -> Testbed:
    return load_testbed(EXAMPLE / "testbed.yaml")
