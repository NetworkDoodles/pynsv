# Advanced install

From pyNSV 0.6.0 on.

For one person, `pip install pynsv` is all it takes. This page is about [a server](server.md) that
several people use: a Linux service that runs without being root, or a container.

There are three ways to get there:

| | Good for |
|---|---|
| [A wizard](#a-linux-service) that asks for everything | One server, by hand |
| [Ansible](#with-ansible), which asks nothing | A server you want to set up again the same way |
| [A container](#a-container) | A machine without systemd |

All of them need two things from you first:

- a certificate for the server's name, and its key, both in PEM
- a client at your identity provider, as in [Single sign-on](#single-sign-on)

## Single sign-on

Everybody signs in with the account they have at your identity provider, over OpenID Connect. Make a
client for pyNSV there first. Whatever you use, it needs to be:

- **confidential**, so it has a secret
- for the **authorization code flow**, with PKCE
- allowed to come back to these two addresses, with your server's name in them:

    | For | Address |
    |---|---|
    | Signing in | `https://pynsv.example.com/signed-in` |
    | After signing out | `https://pynsv.example.com/signed-out` |

pyNSV also has to get the person's groups, because those decide who is a
[viewer and who an operator](server.md#who-may-do-what).

### Keycloak

1. Under **Clients**, choose **Create client**. The type is OpenID Connect, and the client ID `pynsv`.
2. Turn on **Client authentication**, and leave only **Standard flow** on.
3. Put the first address in **Valid redirect URIs** and the second in **Valid post logout redirect
   URIs**.
4. Open the client's **Client scopes**, then `pynsv-dedicated`. Add a mapper by configuration, of the
   type **Group Membership**. Its token claim name is `groups`. Turn **Full group path** off and
   **Add to ID token** on.
5. The secret is on the page **Credentials**.

The settings then are:

```yaml
sign_on:
  issuer: https://sso.example.com/realms/example
  client_id: pynsv
  viewers: [network-readers]
  operators: [network-operators]
```

### Microsoft Entra ID

pyNSV has been tried with Keycloak, and not with Entra ID yet. By Microsoft's documentation it takes
this:

1. Under **App registrations**, make a new one. The redirect URI is the first address, of the type
   **Web**.
2. Under **Certificates & secrets**, make a client secret. Copy its value, not its ID.
3. Under **Token configuration**, add a groups claim with the security groups.

Entra sends the object ID of a group and not its name, so those go in the settings:

```yaml
sign_on:
  issuer: https://login.microsoftonline.com/YOUR-TENANT-ID/v2.0
  client_id: YOUR-APPLICATION-ID
  viewers: [00000000-0000-0000-0000-000000000001]
  operators: [00000000-0000-0000-0000-000000000002]
```

### Another one

Take the issuer from its documentation. It is what stands in front of
`/.well-known/openid-configuration`. If the groups are in a claim with another name, set
`groups_claim` under `sign_on`. If it gives the groups only for a scope of its own, add that one:
`scopes: [openid, profile, email, groups]`.

`serve --check`, further down, asks the provider whether the issuer is right.

## A Linux service

It takes systemd, Python 3.11 or newer and the `ssh` command. On Debian and Ubuntu:

```bash
sudo apt install python3-venv openssh-client git
```

Get the files and read the script, since you are about to run it as root. Then run it:

```bash
git clone https://gitlab.com/networkdoodles/pynsv.git
sudo pynsv/server/install.sh
```

It makes a user `pynsv`, installs the newest release and adds the service, but doesn't start it.

| Where | What | Who can change it |
|---|---|---|
| `/opt/pynsv` | The program | root |
| `/etc/pynsv` | `server.yaml`, the certificate and the key of the vault | you, with sudo |
| `/var/lib/pynsv` | The vault, the SSH keys of the devices, and `network` with the testbed, the checks and the snapshots | the service |
| `/var/log/pynsv` | The audit log, kept for two years | the service |

`pynsv-admin` runs pyNSV as that user, in the `network` folder and with that vault. Use it for
everything below, so that the files keep their owner.

1. Put the certificate in place:

    ```bash
    sudo install -o pynsv -g pynsv -m 0600 tls.pem tls.key /etc/pynsv/
    sudo -u pynsv touch /var/lib/pynsv/known_hosts
    ```

2. Let it ask you for the rest. It writes `server.yaml`, makes the vault, puts the secrets in it and
   asks your identity provider whether the issuer is right. Run it again to change something:

    ```bash
    sudo pynsv-admin setup server /etc/pynsv/server.yaml
    ```

    pyNSV 0.6.0 doesn't have this yet. There, do the same [by hand](#without-the-wizard).

3. Say which devices there are. If you have a [testbed](getting-started.md), copy it first:

    ```bash
    sudo -u pynsv tee /var/lib/pynsv/network/testbed.yaml <testbed.yaml >/dev/null
    ```

    To take them from NetBox, ServiceNow or another [integration](integrations.md), let pyNSV add
    it. It leaves what is in the testbed alone:

    ```bash
    sudo pynsv-admin setup integration
    ```

4. Look at the list of devices, and then collect their SSH keys. This believes whoever answers and
   logs in there, so do it from a network you trust, and only if you know every device on the list:

    ```bash
    sudo pynsv-admin devices --testbed testbed.yaml
    sudo pynsv-admin learn --testbed testbed.yaml --known-hosts /var/lib/pynsv/known_hosts -o first.json
    ```

5. See whether everything is there, and start it:

    ```bash
    sudo pynsv-admin serve /etc/pynsv/server.yaml --check
    sudo systemctl enable --now pynsv
    ```

If it doesn't start, `sudo journalctl -u pynsv` says why. If it does, [open the
pages](#open-the-pages).

The service can use port 443, and that is all it has of what root can do. It can write to its own
two folders and nowhere else, so it can't change its settings or its program either.

### Without the wizard

Change the names in the settings to yours, make the vault and fill it. It asks for each value:

```bash
sudo nano /etc/pynsv/server.yaml
sudo pynsv-admin vault create /var/lib/pynsv/vault.json /etc/pynsv/vault.key
sudo pynsv-admin vault set PYNSV_OIDC_CLIENT_SECRET PYNSV_USERNAME PYNSV_PASSWORD
```

## With Ansible

From the release after 0.6.0 on, the [collection](ansible.md#install) has a role that does all of the above and asks
nothing. Run it again to change a setting, a login or the version.

```yaml
- hosts: pynsv
  become: true
  roles:
    - networkdoodles.pynsv.server
  vars:
    pynsv_server_address: https://pynsv.example.com
    pynsv_server_certificate: files/tls.pem
    pynsv_server_certificate_key: files/tls.key
    pynsv_server_issuer: https://sso.example.com/realms/example
    pynsv_server_client_secret: "{{ vault_pynsv_client_secret }}"
    pynsv_server_viewers: [network-readers]
    pynsv_server_operators: [network-operators]
    pynsv_server_username: pynsv
    pynsv_server_password: "{{ vault_pynsv_password }}"
    pynsv_server_testbed: files/testbed.yaml
    pynsv_server_logins:
      NETBOX_TOKEN: "{{ vault_netbox_token }}"
```

Keep the secrets in Ansible Vault or what you use in its place. The role puts them in pyNSV's own
vault and leaves them out of Ansible's output.

`pynsv_server_known_hosts` takes a file with the SSH keys of the devices. Without one, collect them
on the server as in step 4 above, because pyNSV reads no device whose key it doesn't know.

This lists the other variables:

```bash
ansible-doc -t role networkdoodles.pynsv.server
```

## A container

There is no image to download. You build it from the repository, with the versions the tests ran
with:

```bash
git clone https://gitlab.com/networkdoodles/pynsv.git
cd pynsv
docker build -f server/Dockerfile -t pynsv .
```

Make two folders for it. Inside, pyNSV is user 10001, so they belong to that one:

```bash
mkdir -p server/etc server/data/network
cp server/server.yaml tls.pem tls.key server/etc/
cp testbed.yaml server/data/network/
chmod 600 server/etc/tls.key
sudo chown -R 10001:10001 server/etc server/data
```

In `server/etc/server.yaml`, change the names to yours, set `port` to 8443 and take out
`audit_log`. The container's log then has those lines.

The running container can't write to `etc`. To make the vault and collect the SSH keys, run it with
both folders open:

```bash
alias pynsv-setup='docker run --rm -it -v "$PWD/server/etc:/etc/pynsv" -v "$PWD/server/data:/var/lib/pynsv" -w /var/lib/pynsv/network pynsv'
pynsv-setup vault create /var/lib/pynsv/vault.json /etc/pynsv/vault.key
pynsv-setup vault set PYNSV_OIDC_CLIENT_SECRET PYNSV_USERNAME PYNSV_PASSWORD
pynsv-setup devices --testbed testbed.yaml
pynsv-setup learn --testbed testbed.yaml --known-hosts /var/lib/pynsv/known_hosts -o first.json
pynsv-setup serve /etc/pynsv/server.yaml --check
```

Then start it:

```bash
docker compose -f server/compose.yaml up -d
```

It is on port 443. It isn't root, its own files are read-only, and it has none of the special rights
Docker gives a container by default.

Docker replaces the address of whoever connects in some setups. The audit log then has the address
of Docker's gateway.

## Open the pages

Go to the `address` from `server.yaml` in a browser, for example `https://pynsv.example.com`. The
name has to lead to the server, in your DNS. An IP address or another name doesn't work, because
pyNSV answers only to its own.

1. Choose **Sign in**. Your identity provider asks for your account and sends you back.
2. You are on the dashboard. Your name and whether you are a viewer or an operator are on every page.
3. An operator chooses **Snapshots** and takes the first one. While all is well, make it the
   baseline.

[In a browser](gui.md) says what is on each page.

| What you see | What to do |
|---|---|
| The browser can't connect | Is it running? `sudo systemctl status pynsv`. Does a firewall let the port through? |
| A warning about the certificate | Your browser doesn't know who signed it, or it is for another name. |
| The identity provider says the redirect address is wrong | Put `/signed-in` with your server's name in the client, exactly as above. |
| You are in none of the groups | Add yourself to one that is under `viewers` or `operators`, and sign in again. If you are in one, the groups don't arrive: look at the mapper or the claim. |

## Back it up

Copy `/var/lib/pynsv`, or `server/data` for a container. Everything in it can be copied while pyNSV
runs.

Keep a copy of `vault.key` too, but in another place. Whoever has both can read the logins. Without
the key, nobody can.

To move to another machine, install pyNSV there, put both back and check that the files still
belong to `pynsv`:

```bash
sudo chown -R pynsv:pynsv /etc/pynsv /var/lib/pynsv
```

## Upgrade

Make a backup, get the new files and run the script again. It leaves settings, logins and snapshots
alone, and restarts the service:

```bash
git -C pynsv pull
sudo pynsv/server/install.sh
```

To go back, give it the version you had: `sudo pynsv/server/install.sh 0.6.0`.

For a container, pull, build again and repeat `docker compose -f server/compose.yaml up -d`. Build
again now and then even without a new pyNSV, with `--pull --no-cache`, for the fixes in what is
underneath.

An upgrade or a restart signs everybody out.

## New keys

| What | How |
|---|---|
| The certificate | Put the new files in the place of the old ones, and restart pyNSV. |
| The key of the vault | `vault rekey` with a new file, then name that one in `server.yaml` and restart. |
| The client's secret | Make a new one at the identity provider, then `vault set PYNSV_OIDC_CLIENT_SECRET` and restart. |
| The devices' login | Change it on the devices, then `vault set PYNSV_PASSWORD`. No restart needed. |

With the service, put `sudo pynsv-admin` in front of those commands, and restart with
`sudo systemctl restart pynsv`. With a container, use `pynsv-setup`, and restart with
`docker compose -f server/compose.yaml restart`.

A device with a new SSH key isn't read until you take its old line out of `known_hosts` and collect
the key again. Look at the list of devices before you do: anybody who can add one to your NetBox,
say, can otherwise have the login sent to a machine of their own.

## Take it off

```bash
sudo systemctl disable --now pynsv
sudo rm -r /opt/pynsv /etc/systemd/system/pynsv.service /etc/logrotate.d/pynsv /usr/local/sbin/pynsv-admin
```

That leaves the settings, the logins, the snapshots and the audit log, in `/etc/pynsv`,
`/var/lib/pynsv` and `/var/log/pynsv`.
