"""Shared helpers for the setup and operations scripts.

Not run directly. Everything here exists to keep the other scripts short and to make two
mistakes impossible:

1. **Hardcoded paths.** Every path is derived from :func:`repo_root`, so a clone lands
   wherever the user put it and still works. The previous docs baked one developer's
   absolute path into copy-paste commands, which is the failure this prevents.
2. **Leaked secrets.** Values known to be credentials are wrapped in :class:`Secret`,
   whose ``repr`` is redacted — so a secret cannot reach a traceback, a log line, or an
   AI agent's transcript by accident.

Standard library only, and Python is the one interpreter guaranteed present on any
machine that can run this project at all.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

# --------------------------------------------------------------------------- paths


def repo_root() -> Path:
    """The checkout this script belongs to."""
    return Path(__file__).resolve().parents[1]


def venv_dir() -> Path:
    return repo_root() / ".venv"


def venv_python() -> Path:
    """The venv interpreter, whether or not it exists yet."""
    if os.name == "nt":
        return venv_dir() / "Scripts" / "python.exe"
    return venv_dir() / "bin" / "python"


def venv_script(name: str) -> Path:
    """A console script inside the venv, with the platform's extension."""
    if os.name == "nt":
        return venv_dir() / "Scripts" / f"{name}.exe"
    return venv_dir() / "bin" / name


# Runs inside the venv, because garminconnect is not stdlib. Prints exactly "ok" when
# the stored token logs in *and* a real API call succeeds: login() alone can succeed
# on a token that the next request rejects.
_TOKEN_CHECK = (
    "import sys\n"
    "from garminconnect import Garmin\n"
    "g = Garmin()\n"
    "g.login(sys.argv[1])\n"
    "g.get_full_name()\n"
    "print('ok')\n"
)


def garmin_token_works(tokens: Path) -> bool | None:
    """True if the token at ``tokens`` works, False if it doesn't, None if unknowable.

    A file existing is not a token working. setup_local.py used to skip the login
    whenever the directory was non-empty, so an expired token was kept, uploaded by
    seed_token.py, and the server stayed logged out while every script reported success.
    None means the venv isn't there to ask, so callers must not read it as "fine".
    """
    python = venv_python()
    if not python.exists():
        return None
    try:
        proc = subprocess.run(
            [str(python), "-c", _TOKEN_CHECK, str(tokens)],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.returncode == 0 and proc.stdout.strip().endswith("ok")


def token_dir() -> Path:
    """Where garminconnect caches the Garmin OAuth token."""
    override = os.getenv("GARMINTOKENS")
    if override:
        return Path(override).expanduser()
    return Path("~/.garminconnect").expanduser()


# ------------------------------------------------------------------------- secrets


class Secret:
    """A string that refuses to print itself.

    Scripts here run under agents and in terminals people screenshot. Wrapping a
    credential means an accidental ``print(values)`` or an exception repr shows
    ``Secret(****abcd)`` instead of the value. Call :meth:`reveal` to get the real
    string, which makes every intentional disclosure visible in the source.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __len__(self) -> int:
        return len(self._value)

    def __repr__(self) -> str:
        if not self._value:
            return "Secret(unset)"
        return f"Secret(****{self._value[-4:]})"

    __str__ = __repr__


SECRET_KEYS = frozenset(
    {
        "MCP_SECRET",
        "BROKER_SECRET",
        "ENTRA_CLIENT_SECRET",
        "GARMIN_COACH_SECRET",
        "GARMIN_COACH_BROKER_SECRET",
        "GARMIN_COACH_ENTRA_CLIENT_SECRET",
    }
)


# --------------------------------------------------------------------------- output

_USE_COLOR = sys.stdout.isatty() and os.getenv("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def step(message: str) -> None:
    print(_c("1", f"\n== {message}"))


def ok(message: str) -> None:
    print(f"  {_c('32', 'OK')}   {message}")


def skip(message: str) -> None:
    print(f"  {_c('36', 'SKIP')} {message}")


def warn(message: str) -> None:
    print(f"  {_c('33', 'WARN')} {message}")


def fail(message: str) -> None:
    print(f"  {_c('31', 'FAIL')} {message}")


def die(message: str, code: int = 1) -> "NoReturn":  # type: ignore[valid-type]
    fail(message)
    raise SystemExit(code)


def confirm(prompt: str, assume_yes: bool = False) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return False
    return input(f"{prompt} [y/N] ").strip().lower() in {"y", "yes"}


# ------------------------------------------------------------------- subprocesses


class CommandError(RuntimeError):
    def __init__(self, cmd: Sequence[str], returncode: int, stderr: str) -> None:
        super().__init__(f"{cmd[0]} failed ({returncode}): {stderr.strip()[:400]}")
        self.cmd = list(cmd)
        self.returncode = returncode
        self.stderr = stderr


DRY_RUN = False


def run(
    cmd: Sequence[str],
    *,
    check: bool = True,
    capture: bool = True,
    cwd: Path | None = None,
    stdin_inherit: bool = False,
) -> str:
    """Run a command and return its stdout.

    ``stdin_inherit`` matters for the Garmin login: getpass needs a real terminal, so
    that child must not have its streams captured.
    """
    if DRY_RUN:
        print(f"  (dry-run) {' '.join(cmd)}")
        return ""

    argv = _resolve(cmd)
    try:
        if stdin_inherit:
            proc = subprocess.run(argv, cwd=cwd)
            if check and proc.returncode != 0:
                raise CommandError(cmd, proc.returncode, "")
            return ""
        proc = subprocess.run(
            argv, cwd=cwd, capture_output=capture, text=True, encoding="utf-8", errors="replace"
        )
    except FileNotFoundError as exc:
        raise CommandError(cmd, 127, f"{cmd[0]} not found on PATH") from exc
    if check and proc.returncode != 0:
        raise CommandError(cmd, proc.returncode, proc.stderr or proc.stdout or "")
    return (proc.stdout or "").strip()


def _resolve(cmd: Sequence[str]) -> list[str]:
    """Expand argv[0] to a full path.

    Needed on Windows, where `az` and `azd` are `.cmd` shims: subprocess cannot exec
    those by bare name and raises FileNotFoundError, while shutil.which finds them
    because it honours PATHEXT.
    """
    argv = list(cmd)
    found = shutil.which(argv[0])
    if found:
        argv[0] = found
    return argv


def run_json(cmd: Sequence[str], *, default: Any = None) -> Any:
    try:
        out = run(cmd)
    except CommandError:
        return default
    if not out:
        return default
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return default


def have_tool(name: str) -> bool:
    return shutil.which(name) is not None


TOOL_HELP = {
    "az": "https://learn.microsoft.com/cli/azure/install-azure-cli",
    "azd": "https://learn.microsoft.com/azure/developer/azure-developer-cli/install-azd",
    "docker": "https://docs.docker.com/get-docker/",
    "git": "https://git-scm.com/downloads",
    "claude": "https://claude.com/claude-code",
}


def require_tools(*names: str) -> None:
    missing = [n for n in names if not have_tool(n)]
    if missing:
        lines = [f"    {n}  ->  {TOOL_HELP.get(n, 'see its documentation')}" for n in missing]
        die("missing required tool(s):\n" + "\n".join(lines))


# ------------------------------------------------------------------------- azd env


def azd_env_values() -> dict[str, Any]:
    """Every azd env value, with credentials wrapped in :class:`Secret`.

    One subprocess call, because `azd env get-values` is slow and printing it is exactly
    what we are trying to avoid doing repeatedly.
    """
    try:
        raw = run(["azd", "env", "get-values"], cwd=repo_root())
    except CommandError:
        return {}

    values: dict[str, Any] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"')
        values[key] = Secret(value) if key in SECRET_KEYS else value
    return values


def azd_env_get(key: str, values: dict[str, Any] | None = None) -> str:
    values = azd_env_values() if values is None else values
    value = values.get(key, "")
    return value.reveal() if isinstance(value, Secret) else str(value)


def azd_env_set(key: str, value: str) -> None:
    run(["azd", "env", "set", key, value], cwd=repo_root())


def redacted(values: dict[str, Any]) -> dict[str, str]:
    """A version of the env safe to print or hand to an agent."""
    return {k: (str(v) if isinstance(v, Secret) else str(v)) for k, v in values.items()}


# --------------------------------------------------------------------------- misc


def generate_secret(length: int = 32) -> str:
    import secrets as _secrets

    return _secrets.token_urlsafe(length)


def local_timezone() -> str:
    """The operator's IANA zone, for the container's TZ.

    The container defaults to UTC, which silently makes "today" wrong for anyone not on
    UTC once it is late enough in the day.
    """
    try:
        import tzlocal  # type: ignore

        return str(tzlocal.get_localzone())
    except Exception:  # noqa: BLE001 - tzlocal is not a dependency; fall through
        pass
    try:
        from datetime import datetime

        name = datetime.now().astimezone().tzname()
        # tzname() gives an abbreviation like "PDT", which is not a valid TZ value.
        # Only use it when it happens to look like an IANA zone.
        if name and "/" in name:
            return name
    except Exception:  # noqa: BLE001
        pass
    return "UTC"


def iter_lines(text: str) -> Iterable[str]:
    for line in text.splitlines():
        if line.strip():
            yield line
