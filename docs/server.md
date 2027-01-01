# On a server

From pyNSV 0.6.0 on.

[`pynsv gui`](gui.md) is for one person on their own computer. `pynsv serve` puts the same pages on a
server, for everybody your identity provider vouches for.

```bash
pip install "pynsv[server]"
```

It doesn't start without HTTPS, a sign-on, a [vault](vault.md) for the logins and the SSH keys of
your devices. If something is missing, it says what.

## The settings

Everything is in one YAML file. A path in it starts from the folder the file is in.

```yaml
address: https://pynsv.example.com    # where people find it
folder: /var/lib/pynsv/network        # the testbed, the checks and the snapshots
listen: 0.0.0.0
port: 443
certificate: /etc/pynsv/tls.pem
certificate_key: /etc/pynsv/tls.key
vault: /var/lib/pynsv/vault.json
vault_key: /etc/pynsv/vault.key
known_hosts: /var/lib/pynsv/known_hosts
audit_log: /var/log/pynsv/audit.log
sign_on:
  issuer: https://sso.example.com/realms/example
  client_id: pynsv
  viewers: [network-readers]
  operators: [network-operators]
```

| Setting | What it is |
|---|---|
| `address` | The address people type. Its name has to be for pyNSV alone. |
| `folder` | The same kind of folder `pynsv gui` works on. |
| `listen`, `port` | Where it listens. The default is `127.0.0.1`, port 8443. |
| `certificate`, `certificate_key` | For HTTPS, both in PEM. Restart pyNSV when you renew them. |
| `vault`, `vault_key` | What `pynsv vault create` made. |
| `known_hosts` | The devices' SSH keys. |
| `audit_log` | Who did what. Without it, those lines go to standard output. |
| `workers` | How many devices to read at once. The default is 10. |

If a web server on the same machine already does the HTTPS, leave out both `certificate` settings
and have it pass requests on to pyNSV. It has to keep the `Host` header as it is, and to add the
address of whoever asks to `X-Forwarded-For`, or write a new one. If it passes on what somebody sent
in that header, they choose what address is in the audit log. pyNSV then listens on this machine
only.

## Get it going

1. At your identity provider, make a client for pyNSV. It is confidential, uses the authorization
   code flow with PKCE, and has these two addresses:

    | For | Address |
    |---|---|
    | Signing in | `https://pynsv.example.com/signed-in` |
    | After signing out | `https://pynsv.example.com/signed-out` |

    It also has to put the person's groups in a claim called `groups`. If yours has another name,
    set `groups_claim` under `sign_on`.

2. Make a [vault](vault.md), and put the client's secret and the login for the devices in it:

    ```bash
    pynsv vault set PYNSV_OIDC_CLIENT_SECRET PYNSV_USERNAME PYNSV_PASSWORD
    ```

3. Look at the list of devices, and then collect their SSH keys. This believes whoever answers and
   logs in there, so do it from a network you trust, and only if you know every device on the list.
   Anybody who can add a device to your NetBox, say, could otherwise get the login:

    ```bash
    pynsv devices --testbed testbed.yaml
    pynsv learn --testbed testbed.yaml --known-hosts known_hosts -o baseline.json
    ```

4. See whether everything is there. This also asks the identity provider:

    ```bash
    pynsv serve server.yaml --check
    ```

5. Start it:

    ```bash
    pynsv serve server.yaml
    ```

Anybody who can reach its port can keep it busy, as with every server, so let only the networks
that need it get there.

Run it as a user of its own, and not as root. The [advanced install](advanced-install.md) does that, as
a Linux service or in a container.

## Who may do what

| | Viewers | Operators | Whoever runs the server |
|---|---|---|---|
| Look at every page and download reports | yes | yes | |
| Take a snapshot, choose the baseline | | yes | |
| Send results to ServiceNow, NetBox or Nautobot | | yes | |
| Change the testbed, the checks and the logins | | | yes, in the files |

Somebody in both groups is an operator. Somebody in neither doesn't get in.

The pages don't add devices or checks here, unlike those of `pynsv gui`. pyNSV logs in with the
account from the vault, so whoever could name a machine to log in to could have that password sent
there. For the same reason it doesn't read a device whose SSH key isn't in `known_hosts`.

Somebody is signed out after eight hours, or after one hour without opening a page. Until then they
keep the role they came with, also if their groups change. Restarting pyNSV signs everybody out.
**Sign out** ends the session at the identity provider too, if that has a page for it.

## Who did what

The audit log has one line of JSON for each of these:

- somebody signed in or out, or wasn't let in
- somebody took a snapshot, chose a baseline or sent results somewhere
- a viewer tried to

```json
{"time": "2027-01-04T09:12:41.118+00:00", "event": "snapshot", "outcome": "asked", "address": "192.0.2.40", "who": {"name": "Ann Example", "role": "operator", "subject": "5f1c", "issuer": "https://sso.example.com/realms/example"}, "id": "9c41d07be2aa"}
{"time": "2027-01-04T09:13:02.540+00:00", "event": "snapshot", "outcome": "done", "address": "192.0.2.40", "who": {"name": "Ann Example", "role": "operator", "subject": "5f1c", "issuer": "https://sso.example.com/realms/example"}, "id": "9c41d07be2aa", "saved": "snapshots/2027-01-04-091302.json"}
```

The first line is written before anything is done. If that isn't possible, because the disk is full
for example, nothing is done. Looking at pages isn't in the log. No login is ever in it.

Of what was refused, it has the first 30 lines a minute for each person, and for everybody who isn't
signed in together. The next line then says how many were `left_out`. Otherwise anybody could fill
the disk.

You can move the file away to rotate it, and pyNSV makes a new one. It doesn't have to be restarted.
