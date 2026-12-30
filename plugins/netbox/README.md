# pyNSV for NetBox

Shows the results of [pyNSV](https://pynsv.readthedocs.io/) checks on the page of a device: which
checks failed and why, what changed since the baseline, and the results before that.

`pynsv check --send` puts them there. The plugin only keeps and shows them, and never logs in to
a device.

It is for NetBox 4.7. In the Python environment of NetBox:

```bash
pip install netbox-pynsv
```

[Results in NetBox or Nautobot](https://pynsv.readthedocs.io/en/latest/results-in-netbox/) has the
rest of the setup.
