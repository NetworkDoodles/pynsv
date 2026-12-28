# Writing tests

For what must be true of a table, such as "every BGP session is up",
[checks in YAML](checks.md) take no Python. This page is about pytest, for everything
else.

A test that takes `device` runs once per device in the testbed. `learn` returns
a feature's model.

```python
def test_no_bgp_session_is_down(device, learn):
    down = [p.address for p in learn(device, "bgp").neighbors.values()
            if p.admin_up and p.state != "established"]
    assert not down, f"{device.name}: BGP down to {', '.join(down)}"
```

`admin_up` leaves out the neighbours that are shut down in the config on
purpose.

```bash
pytest --testbed lab.yaml                        # live, over SSH
pytest --testbed lab.yaml --record recordings    # live, and keep what devices said
pytest --testbed lab.yaml --replay recordings    # no network
```

Mark a test `@pytest.mark.live` if it only makes sense against real devices; it
is skipped under `--replay`.
