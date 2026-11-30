#!/bin/sh
cd "$(dirname "$0")" || exit 1
PY=python3
[ -x .venv/bin/python ] && PY=.venv/bin/python
exec "$PY" -W ignore::ResourceWarning -m unittest discover -s tests "$@"
