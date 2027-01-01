# Logins in a vault

From pyNSV 0.6.0 on.

pyNSV can keep device logins in one encrypted file. That is for a pyNSV that runs without anybody
to type them: a scheduled job, or a machine several people use. On your own computer, the
environment or the login page of [`pynsv gui`](gui.md) is all you need.

```bash
pip install "pynsv[ssh,vault]"
```

## Make one

The vault is two files, the logins and the key that opens them. They have to be in different
folders, so that a backup of one isn't a copy of both:

```bash
pynsv vault create /var/lib/pynsv/vault.json /etc/pynsv/vault.key
export PYNSV_VAULT=/var/lib/pynsv/vault.json
export PYNSV_VAULT_KEY_FILE=/etc/pynsv/vault.key
```

Both folders have to be there already. Keep a copy of the key somewhere safe. Without it nobody can
read the vault, and that includes you.

## Put a login in

```bash
pynsv vault set
```

It asks for `PYNSV_USERNAME` and `PYNSV_PASSWORD`, and a password doesn't show while you type it.
From then on, every pyNSV command, the pages in a browser, the pytest plugin and the
[MCP server](mcp.md) find the login by themselves.

A vault holds values under the names of the variables pyNSV would otherwise read, so a testbed that
works with the environment works with a vault as it is. That goes for a device's own `username_env`
and `password_env`, for `PYNSV_ENABLE`, for a
[jump host](getting-started.md#through-a-jump-host), and for the logins to
[ServiceNow](servicenow.md), [SolarWinds](solarwinds.md), [SuzieQ](suzieq.md),
[Infrahub](infrahub.md), [NetBox and Nautobot](netbox.md):

```bash
pynsv vault set CORE_USERNAME CORE_PASSWORD NETBOX_TOKEN
```

What is set in the environment comes first. `pynsv vault list` says which names are in the vault and
which of them the environment hides. No command shows a value.

| Command | What it does |
|---|---|
| `pynsv vault set NAME ...` | Asks for each value and keeps it. |
| `pynsv vault set NAME --stdin` | Takes one value from standard input, for a script. |
| `pynsv vault list` | The names in the vault. |
| `pynsv vault remove NAME ...` | Takes a login out. |
| `pynsv vault rekey FILE` | Encrypts the vault anew, with a new key in `FILE`. |

A change counts from the next connection on. Nothing has to be restarted.

## What it protects against

- **Somebody gets the vault, but not the key**, from a backup or a disk. All they can learn is
  roughly how much is in it. The names are encrypted too.
- **Somebody changes the vault without the key.** pyNSV notices and refuses to use it. Putting an
  older copy of the same vault back does work, as it has to for a backup.
- **Another user of the machine.** Only the user who made the files can read them, and pyNSV
  refuses a key that everybody can get at. On Windows it doesn't check that, so keep the key in
  your own user folder.

It doesn't protect against somebody who controls the machine, or can run programs as the user pyNSV
runs as. A program that logs in by itself has to be able to open its own vault, and so can they.
Give pyNSV an account that can only read: `show` commands are all it sends.

## A new key

```bash
pynsv vault rekey /etc/pynsv/vault-2.key
export PYNSV_VAULT_KEY_FILE=/etc/pynsv/vault-2.key
```

Backups from before still need the old key. If somebody may have had both the vault and its key, a
new key isn't enough: change the passwords on the devices.

The encryption is AES-256-GCM, from the Python package
[cryptography](https://cryptography.io/).
