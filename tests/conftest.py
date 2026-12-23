from pathlib import Path

import pytest

from netplumb.inventory import Testbed, load_testbed

EXAMPLE = Path(__file__).parent.parent / "examples" / "prepost"


@pytest.fixture
def example() -> Path:
    return EXAMPLE


@pytest.fixture
def example_testbed() -> Testbed:
    return load_testbed(EXAMPLE / "testbed.yaml")
