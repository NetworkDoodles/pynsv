# Integrations

What pyNSV works with, and what each does. None of them is needed.

| With | It gives pyNSV devices | pyNSV gives it results | |
|---|---|---|---|
| [NetBox and Nautobot](netbox.md) | yes | yes, with [a plugin](results-in-netbox.md) | |
| [ServiceNow](servicenow.md) | yes, from the CMDB | yes, as a work note on a change | |
| [SolarWinds](solarwinds.md) | yes | | |
| [SuzieQ](suzieq.md) | yes | | from the release after 0.6.0 |
| [Infrahub](infrahub.md) | yes | | from the release after 0.6.0 |
| [Ansible](ansible.md) | | yes, in a playbook | |
| [GitLab CI, GitHub Actions, Jenkins, cron](ci.md) | | yes, as a report | |
| [An MCP client](mcp.md) | | yes, as answers | |
| [ANTA](anta.md), Arista's own tests | | | pyNSV runs them |
| [Genie](genie.md), Cisco's parsers | | | pyNSV uses them |

## Set one up

From the release after 0.6.0 on, pyNSV asks for what it needs, looks whether that gives devices, and adds it to the
testbed:

```bash
pynsv setup integration
```

It keeps the login in your [vault](vault.md) if you have one, and never in the testbed. On
[a server](server.md), run `sudo pynsv-admin setup integration`.

### By hand

One that gives pyNSV devices is a few lines in the testbed. This is all it takes for NetBox:

```yaml
netbox:
  url: https://netbox.example.com
  filters: {site: hq, status: active}
```

Its token never goes in that file. It comes from the environment, or from a [vault](vault.md):

```bash
pynsv vault set NETBOX_TOKEN
```

Then see which devices that gives. Nothing logs in to them yet:

```bash
pynsv devices --testbed testbed.yaml
```

Each page above has the lines and the names for its product. In a browser, the page **Integrations**
has them too, ready to copy.

On [a server](server.md) the testbed is `/var/lib/pynsv/network/testbed.yaml`, and the token goes in
with `sudo pynsv-admin vault set NETBOX_TOKEN`.
