# pyNSV for Nautobot

Shows the results of [pyNSV](https://pynsv.readthedocs.io/) checks on the page of a device: which
checks failed and why, what changed since the baseline, and the results before that.

`pynsv check --send` puts them there. The plugin only keeps and shows them, and never logs in to
a device.

[Results in NetBox or Nautobot](https://pynsv.readthedocs.io/en/latest/results-in-netbox/) says how
to install it.
