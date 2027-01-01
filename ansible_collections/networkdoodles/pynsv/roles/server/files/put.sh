#!/bin/sh
# Writes standard input to a file, and says whether that changed anything. It runs as the service's
# user: root would follow a link that user left there to anywhere.
set -eu
umask 077
new=$(mktemp "$1.XXXXXX")
trap 'rm -f "$new"' EXIT
cat >"$new"
if [ -f "$1" ] && cmp -s "$new" "$1"; then
    echo same
else
    mv -f "$new" "$1"
    echo changed
fi
