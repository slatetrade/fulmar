#!/bin/bash
set -e

/setup.sh

/usr/local/bin/h3-interop --check-case

if [ "$ROLE" == "client" ]; then
  /wait-for-it.sh sim:57832 -s -t 30
  exec /usr/local/bin/h3-interop >/logs/log.txt 2>&1
elif [ "$ROLE" == "server" ]; then
  exec /usr/local/bin/h3-interop >/logs/log.txt 2>&1
else
  echo "unknown ROLE: $ROLE" >&2
  exit 1
fi
