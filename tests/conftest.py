import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bulwark import config  # noqa: E402

BASE = """
[system]
mode = "auto"
configured = true
[interfaces]
wan = ["eth0"]
lan = ["eth1", "eth2"]
[engine]
allowlist = ["203.0.113.5"]
[threatintel]
enabled = false
"""


@pytest.fixture
def cfg():
    return config.load(text=BASE)
