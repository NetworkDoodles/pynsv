# ServiceNow

pyNSV can put the results of a check on a change, and take devices from the CMDB. Each works
without the other.

!!! note
    The work note, the report and the device list have been tried on a live developer instance,
    with a user name and a password. An API key and an OAuth client have only been tested against
    a stand-in. Try it on a change in a test instance first.

## Results on a change

```yaml
# testbed.yaml
servicenow:
  url: https://example.service-now.com
devices:
  leaf1: {host: 192.0.2.11, platform: eos}
```

```bash
export SERVICENOW_TOKEN=...
pynsv check --baseline before.json --checks checks.yaml --testbed testbed.yaml --change CHG0030001
```

The change gets a work note with the outcome, and the whole report as an attached page. The number of
a change task (`CTASK...`) works too. pyNSV changes nothing else: it doesn't approve, close or move a
change.

The GUI [does the same](gui.md#on-a-servicenow-change) from a comparison, and shows the note first.

The devices can come from [NetBox, Nautobot](netbox.md) or [SolarWinds](solarwinds.md) as well.

If the results don't arrive, the answer is still printed, and the exit code is 2, or 1 if a check
failed.

## Devices from the CMDB

Name a table, and the devices come from there:

```yaml
servicenow:
  url: https://example.service-now.com
  table: cmdb_ci_netgear
  filters: {location.name: Amsterdam}
  platforms: {C9300-48P: iosxe}
```

- **The address** is the field `ip_address`.
- **The platform** is found in the short description, where ServiceNow Discovery writes what the
  device says about itself. If yours has something else there, give the model or the class a platform
  under `platforms`.

A device without one of these is left out, and `pynsv devices --testbed testbed.yaml` says why.

## The login

One of these, in environment variables:

| Login | Variables |
|---|---|
| An API key | `SERVICENOW_TOKEN` |
| An OAuth client, with the grant type client credentials | `SERVICENOW_CLIENT_ID` and `SERVICENOW_CLIENT_SECRET` |
| A user name and a password | `SERVICENOW_USERNAME` and `SERVICENOW_PASSWORD` |

If several are set, the first one here is used. It needs to:

- read and write changes, and add attachments, for `--change`
- read the table, for devices

ServiceNow can accept a work note and drop it without an error if the login may not write that
field. Look at the change after the first time.

## Options

| Option | What it is |
|---|---|
| `url` | The address of your instance. |
| `table` | The CMDB table with the devices. Without it, none come from ServiceNow. |
| `filters` | Which devices, by the fields of the table. Without an `operational_status`, only those that are operational. |
| `platforms` | What a model or a class stands for. This goes first. |
| `token_env`, `username_env`, `password_env` | The environment variables with the login, if they have other names. |
| `ca_file`, `verify` | As for [NetBox](netbox.md#options). |
