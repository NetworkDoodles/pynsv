# Advanced install

From pyNSV 0.6.0 on.

For one person, `pip install pynsv` is all it takes. This page is about [a server](server.md) that
several people use: a Linux service that runs without being root, or a container.

Both need two things from you first:

- a certificate for the server's name, and its key, both in PEM
- a client at your identity provider, as in [Get it going](server.md#get-it-going)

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

1. Put the certificate in place, and change the names in the settings to yours:

    ```bash
    sudo install -o pynsv -g pynsv -m 0600 tls.pem tls.key /etc/pynsv/
    sudo nano /etc/pynsv/server.yaml
    ```

2. Make the vault and fill it. It asks for each value:

    ```bash
    sudo pynsv-admin vault create /var/lib/pynsv/vault.json /etc/pynsv/vault.key
    sudo pynsv-admin vault set PYNSV_OIDC_CLIENT_SECRET PYNSV_USERNAME PYNSV_PASSWORD
    ```

3. Add your [testbed](getting-started.md), and your checks if you have them:

    ```bash
    sudo -u pynsv tee /var/lib/pynsv/network/testbed.yaml <testbed.yaml >/dev/null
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

If it doesn't start, `sudo journalctl -u pynsv` says why.

The service can use port 443, and that is all it has of what root can do. It can write to its own
two folders and nowhere else, so it can't change its settings or its program either.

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
