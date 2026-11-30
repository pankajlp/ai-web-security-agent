#!/bin/sh
# Starts the agent on http://localhost:8780. Uses the project's own Python environment when it exists
# (that is where Playwright lives); otherwise plain python3, without browser discovery.
cd "$(dirname "$0")" || exit 1
PY=python3
[ -x .venv/bin/python ] && PY=.venv/bin/python
export PORT="${PORT:-8780}"
exec "$PY" -m secagent.server
