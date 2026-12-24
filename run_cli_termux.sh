#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON:-python}"
exec "$PYTHON_BIN" tgexport.py "$@"
