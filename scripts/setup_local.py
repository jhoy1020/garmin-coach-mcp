#!/usr/bin/env python
"""Set up this checkout for local use, from a fresh clone to a working MCP server.

    python scripts/setup_local.py

Does five things, each detect-then-act so re-running is safe and prints SKIP rather than
redoing work:

    1. check the Python version
    2. create .venv and install the package into it
    3. run the one-time Garmin login (interactive)
    4. register the server with Claude Code, using *this* checkout's path
    5. enable the pre-commit credential scanner

Step 3 is the only interactive moment, and the only place a password is ever typed. It
runs as a child process with the real terminal attached, so the password goes straight to
Garmin — never through a chat transcript, and never through this script.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import venv
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import (  # noqa: E402
    CommandError,
    confirm,
    die,
    garmin_token_works,
    have_tool,
    ok,
    repo_root,
    run,
    skip,
    step,
    token_dir,
    venv_python,
    venv_script,
    warn,
)

MIN_PYTHON = (3, 10)


def check_python() -> None:
    step("Python version")
    if sys.version_info < MIN_PYTHON:
        die(
            f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required, this is "
            f"{sys.version_info.major}.{sys.version_info.minor}. "
            "Install a newer Python and re-run with it."
        )
    ok(f"Python {sys.version_info.major}.{sys.version_info.minor} at {sys.executable}")


def create_venv(dev: bool) -> None:
    step("Virtual environment")
    py = venv_python()
    if py.exists():
        skip(f".venv already exists ({py})")
    else:
        venv.EnvBuilder(with_pip=True, clear=False).create(repo_root() / ".venv")
        ok(f"created {repo_root() / '.venv'}")

    step("Install")
    target = ".[dev]" if dev else "."
    run([str(py), "-m", "pip", "install", "--quiet", "--upgrade", "pip"], cwd=repo_root())
    run([str(py), "-m", "pip", "install", "--quiet", "-e", target], cwd=repo_root())
    ok(f"installed {target} into .venv")


def garmin_login(skip_login: bool) -> None:
    step("Garmin login")
    tokens = token_dir()
    if tokens.exists() and any(tokens.iterdir()):
        works = garmin_token_works(tokens)
        if works:
            skip(f"the Garmin token at {tokens} still works")
            return
        if works is None:
            skip(f"a Garmin token exists at {tokens}, but it couldn't be tested")
            print("     (re-run `python scripts/setup_local.py --force-login` if it expired)")
            return
        warn(f"the Garmin token at {tokens} no longer works; logging in again")
    if skip_login:
        warn("skipped; tools will return garmin_not_authenticated until you log in")
        return

    login = venv_script("garmin-coach-login")
    if not login.exists():
        die(f"expected {login} after install — the install step did not complete")

    print("  You will be asked for your Garmin email, password and MFA code.")
    print("  This runs as a separate process; the password is never seen by this script.")
    try:
        # stdin_inherit is essential: getpass needs a real terminal.
        run([str(login)], cwd=repo_root(), stdin_inherit=True)
    except CommandError:
        warn("login did not complete — re-run this script when ready")
        return
    ok(f"token saved to {tokens}")


def _mcp_command() -> list[str]:
    """The command Claude Code should launch, derived from this checkout."""
    return [str(venv_python()), "-m", "garmin_coach_mcp.server"]


def _manual_instructions(name: str, scope: str) -> None:
    cmd = _mcp_command()
    print("\n  Register it manually with either of these:\n")
    print(f"    claude mcp add {name} -s {scope} -- {' '.join(cmd)}\n")
    print("  or, for Claude Desktop, add to claude_desktop_config.json:\n")
    print(
        json.dumps(
            {"mcpServers": {name: {"command": cmd[0], "args": cmd[1:]}}},
            indent=2,
        )
    )


def register_mcp(name: str, scope: str, force: bool, skip_register: bool) -> None:
    step("Register with Claude Code")
    if skip_register:
        skip("registration skipped")
        _manual_instructions(name, scope)
        return

    if not have_tool("claude"):
        warn("the `claude` CLI is not on PATH")
        _manual_instructions(name, scope)
        return

    listed = run(["claude", "mcp", "list"], check=False)
    already = name in listed
    if already and not force:
        # The common broken state is a registration pointing at a checkout that has
        # since moved, so check the path rather than just the name.
        if str(venv_python()) in listed:
            skip(f"{name} is already registered and points at this checkout")
            return
        warn(f"{name} is registered but does not point at {venv_python()}")
        if not confirm("  Re-register it against this checkout?"):
            _manual_instructions(name, scope)
            return
        force = True

    if already and force:
        run(["claude", "mcp", "remove", name], check=False)

    try:
        run(["claude", "mcp", "add", name, "-s", scope, "--", *_mcp_command()])
    except CommandError as exc:
        warn(f"registration failed: {exc}")
        _manual_instructions(name, scope)
        return
    ok(f"registered `{name}` -> {' '.join(_mcp_command())}")


def install_hooks(enabled: bool) -> None:
    if not enabled:
        return
    import install_hooks as hooks

    hooks.main(["--quiet"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dev", action="store_true", help="also install test dependencies")
    parser.add_argument("--name", default="garmin-coach", help="MCP server name (default: garmin-coach)")
    parser.add_argument("--scope", default="user", choices=["user", "project", "local"])
    parser.add_argument("--skip-login", action="store_true", help="don't run the Garmin login")
    parser.add_argument("--force-login", action="store_true", help="log in even if a token exists")
    parser.add_argument("--skip-register", action="store_true", help="don't touch the MCP client config")
    parser.add_argument("--force", action="store_true", help="re-register even if already present")
    parser.add_argument("--no-hooks", action="store_true", help="don't enable the pre-commit scanner")
    args = parser.parse_args(argv)

    print("Setting up garmin-coach-mcp in", repo_root())

    check_python()
    create_venv(args.dev)

    if args.force_login:
        tokens = token_dir()
        if tokens.exists() and any(tokens.iterdir()):
            print(f"\n  --force-login: ignoring the existing token at {tokens}")
        login = venv_script("garmin-coach-login")
        step("Garmin login")
        try:
            run([str(login)], cwd=repo_root(), stdin_inherit=True)
            ok("logged in")
        except CommandError:
            warn("login did not complete")
    else:
        garmin_login(args.skip_login)

    register_mcp(args.name, args.scope, args.force, args.skip_register)
    install_hooks(not args.no_hooks)

    step("Done")
    print("  Verify with:  python scripts/doctor.py")
    print("  Then restart Claude Code and ask it something about your Garmin data.")
    print("\n  For phone access, see docs/remote-setup.md (python scripts/deploy.py).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
