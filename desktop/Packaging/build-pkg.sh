#!/bin/sh
set -eu
mode=app
if [ "${1:-}" = --legacy-site ]; then
    mode=site-app
    shift
fi
[ "$#" = 2 ] || { echo "usage: $0 [--legacy-site] <Roamfin.app> <output.pkg>" >&2; exit 2; }
exec /bin/sh "$(dirname "$0")/package.sh" "$mode" "$2" "$1"
