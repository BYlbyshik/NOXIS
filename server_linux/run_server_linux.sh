#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -x .venv/bin/python ]]; then
    "${PYTHON_BIN:-python3}" -m venv .venv
fi
if [[ ! -f .venv/.dependencies-installed || requirements.txt -nt .venv/.dependencies-installed ]]; then
    .venv/bin/python -m pip install -r requirements.txt
    touch .venv/.dependencies-installed
fi
exec .venv/bin/python -X utf8 noxis_bridge_server.py "$@"
