"""Where packets go: the way to an address, and what a change did to every path.

Worked out from the routing tables in a snapshot. No device and no server is needed.
"""
from .changes import compare, faults
from .network import Known, Network
from .trace import trace

__all__ = ["Known", "Network", "compare", "faults", "trace"]
