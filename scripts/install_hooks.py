#!/usr/bin/env python
"""Turn on the pre-commit credential scanner for this clone.

Git hooks are per-clone and off by default, so before this existed the scanner protected
exactly the machines whose owner had read the right line of the README. `setup_local.py`
calls this by default, which is what makes it on-by-default for everyone.

Also rewrites `.githooks/pre-commit` to find a working interpreter. The hook used to
invoke bare `python`, which on a stock Windows box is the Store stub and fails with a
message nobody can act on.

    python scripts/install_hooks.py            # enable
    python scripts/install_hooks.py --uninstall
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import CommandError, ok, repo_root, run, skip, step, warn  # noqa: E402

HOOK_BODY = """#!/bin/sh
# Refuse to let credentials or personal data reach a commit.
#
# Enabled by: python scripts/install_hooks.py   (or git config core.hooksPath .githooks)
#
# Interpreter resolution matters here: a bare `python` is the Microsoft Store stub on a
# stock Windows install and may not exist at all in a venv-only setup, and a hook that
# cannot start is a hook that silently protects nothing.
set -e
root="$(git rev-parse --show-toplevel)"

for candidate in \\
    "$root/.venv/Scripts/python.exe" \\
    "$root/.venv/bin/python" \\
    python3 \\
    python
do
    if command -v "$candidate" >/dev/null 2>&1 || [ -x "$candidate" ]; then
        exec "$candidate" "$root/scripts/check_secrets.py"
    fi
done

echo "pre-commit: no Python interpreter found; cannot scan for secrets." >&2
echo "Install Python or run: git config --unset core.hooksPath" >&2
exit 1
"""


def _write_hook() -> bool:
    hook = repo_root() / ".githooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    existing = hook.read_text(encoding="utf-8") if hook.exists() else ""
    if existing == HOOK_BODY:
        return False
    hook.write_text(HOOK_BODY, encoding="utf-8", newline="\n")
    try:
        hook.chmod(0o755)
    except OSError:
        pass  # Windows; git handles the bit itself
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uninstall", action="store_true", help="disable the hook")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    if not args.quiet:
        step("Pre-commit credential scanner")

    try:
        run(["git", "rev-parse", "--show-toplevel"], cwd=repo_root())
    except (CommandError, FileNotFoundError):
        warn("not a git repository (or git is missing) — nothing to install")
        return 0

    if args.uninstall:
        try:
            run(["git", "config", "--unset", "core.hooksPath"], cwd=repo_root(), check=False)
        except CommandError:
            pass
        ok("hook disabled")
        return 0

    if _write_hook():
        ok("wrote .githooks/pre-commit")
    else:
        skip(".githooks/pre-commit already current")

    current = run(
        ["git", "config", "--get", "core.hooksPath"], cwd=repo_root(), check=False
    ).strip()
    if current == ".githooks":
        skip("core.hooksPath already set")
    else:
        run(["git", "config", "core.hooksPath", ".githooks"], cwd=repo_root())
        ok("core.hooksPath -> .githooks")

    if not args.quiet:
        print("\n  Every commit now runs scripts/check_secrets.py first.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
