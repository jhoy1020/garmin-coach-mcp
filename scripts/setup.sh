#!/bin/sh
# Bootstrap shim: find a Python and hand over to setup_local.py.
#
# Deliberately contains no logic — see the note in setup.ps1.
set -e

dir="$(cd "$(dirname "$0")" && pwd)"

for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        exec "$candidate" "$dir/setup_local.py" "$@"
    fi
done

echo "No Python found. Install Python 3.10+ and re-run." >&2
exit 1
