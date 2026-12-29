"""Checks written in YAML: what must be true on the network, for people who don't write Python.

    checks:
      - name: Every BGP session is up
        devices: spine*
        bgp:
          every: {state: established}

``load`` reads files of them, and ``run`` makes them on a snapshot. The names of the
tables and their fields are the ones the models have.
"""
from .reader import Check, CheckError, load
from .runner import Checked, Result, configs, make, needs, on_configs, plan, run

__all__ = ["Check", "CheckError", "Checked", "Result", "configs", "load", "make", "needs",
           "on_configs", "plan", "run"]
