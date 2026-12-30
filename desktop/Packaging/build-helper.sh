#!/bin/sh
set -eu
[ "$#" = 1 ] || { echo "usage: $0 <output.pkg>" >&2; exit 2; }
exec /bin/sh "$(dirname "$0")/package.sh" helper "$1"
