#!/bin/sh
# Puts pynsv serve on a Linux machine with systemd. Run it again to upgrade.
#   sudo ./install.sh                 the newest release
#   sudo ./install.sh 0.6.0           that release
#   sudo ./install.sh /path/to/pynsv  from a checkout or a wheel
# It never changes a setting, a login or a snapshot that is already there.
set -eu
umask 022
here=$(cd "$(dirname "$0")" && pwd)
python=${PYTHON:-python3}
fail() { echo "install.sh: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run this with sudo"
[ -d /run/systemd/system ] || fail "this machine doesn't run systemd. There is a container too"
command -v ssh >/dev/null || fail "pyNSV reads devices with ssh: install openssh-client first"
command -v setpriv >/dev/null || fail "setpriv is missing. It is in util-linux"
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
    fail "it takes Python 3.11 or newer. Name one with: sudo PYTHON=/usr/bin/python3.12 $0"
"$python" -c 'import ensurepip, venv' 2>/dev/null ||
    fail "Python can't make an environment. On Debian and Ubuntu, install python3-venv"

case ${1:-} in
    "") what="pynsv[server]>=0.6" ;;
    /*) [ -e "$1" ] || fail "there is no $1"; what="pynsv[server] @ file://$1" ;;
    [0-9]*) what="pynsv[server]==$1" ;;
    *) fail "give a version such as 0.6.0, or a path that starts with /" ;;
esac

# Its home is where it can't write: ssh takes settings from there, and some of those run programs.
id pynsv >/dev/null 2>&1 || useradd --system --user-group --home-dir /opt/pynsv --no-create-home \
    --shell "$(command -v nologin || echo /bin/false)" pynsv

# The program belongs to root, so the service can't change what it runs.
[ -x /opt/pynsv/bin/python ] || "$python" -m venv /opt/pynsv
/opt/pynsv/bin/python -m pip install --quiet --disable-pip-version-check --upgrade "$what"

# Its settings and keys. The service can read these, and systemd keeps it from writing there.
install -d -o pynsv -g pynsv -m 0700 /etc/pynsv /var/lib/pynsv /var/log/pynsv
# What is in those folders is up to the service's user. Root would follow a link somebody left
# there to anywhere, so this is done as that user.
as_pynsv() { setpriv --reuid=pynsv --regid=pynsv --clear-groups --no-new-privs "$@"; }
as_pynsv mkdir -p -m 0700 /var/lib/pynsv/network
as_pynsv test -e /etc/pynsv/server.yaml ||
    as_pynsv sh -c 'umask 077; cat >/etc/pynsv/server.yaml' <"$here/server.yaml"
install -m 0755 "$here/pynsv-admin" /usr/local/sbin/pynsv-admin
install -m 0644 "$here/pynsv.service" /etc/systemd/system/pynsv.service
[ ! -d /etc/logrotate.d ] || install -m 0644 "$here/pynsv.logrotate" /etc/logrotate.d/pynsv
systemctl daemon-reload

/opt/pynsv/bin/python -c 'from importlib.metadata import version; print("pyNSV", version("pynsv"), "is installed")'
if systemctl is-active --quiet pynsv; then
    systemctl restart pynsv
    echo "The service has been restarted"
else
    echo "Next: https://pynsv.readthedocs.io/en/latest/advanced-install/"
fi
