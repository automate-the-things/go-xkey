#!/bin/sh
# sudo-with-env-root.sh ENV_FILE COMMAND [ARG...]
#
# The root half of sudo-with-env.sh, which starts it under sudo; do not run it
# by hand. It reads the export lines sudo-with-env.sh wrote to ENV_FILE,
# removes the file, sets the variables and becomes COMMAND. A file that cannot
# be read or removed stops it before COMMAND starts.
set -eu

exports=$(cat -- "$1")
rm -f -- "${1:?}"
shift
eval "$exports"
exec "$@"
