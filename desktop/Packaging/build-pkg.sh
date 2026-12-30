#!/bin/sh
set -eu
[ "$#" = 2 ] || { echo "usage: $0 <Roamfin.app> <output.pkg>" >&2; exit 2; }
exec /bin/sh "$(dirname "$0")/package.sh" app "$2" "$1"
