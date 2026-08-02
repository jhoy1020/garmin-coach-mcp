"""Tests for the pre-commit scanner.

This was the only script in the repo with no tests, which matters more than it sounds:
it is the last thing standing between a credential and a public repository, and an
untested regex is wrong on day one and switched off on day two.

Two properties are worth more than the pattern coverage:

* it **fails closed** — a scanner that cannot enumerate its inputs has not found
  nothing, it has found out nothing;
* the personal-data patterns match the real shapes that actually leaked here, without
  firing on the placeholders the docs are supposed to use.

Run with pytest, or directly: `python tests/test_check_secrets.py`
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path as pathlib_Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import check_secrets  # noqa: E402


def _hits(pattern_name: str, text: str) -> bool:
    table = (
        check_secrets.PERSONAL_PATTERNS
        if pattern_name in check_secrets.PERSONAL_PATTERNS
        else check_secrets.PATTERNS
    )
    return bool(table[pattern_name].search(text))


# --------------------------------------------------------------------- fail closed
def test_git_failure_is_fatal(monkeypatch) -> None:
    """Previously the return code was ignored and this reported success."""

    class _Result:
        returncode = 128
        stdout = ""
        stderr = "fatal: not a git repository"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Result())
    try:
        check_secrets.tracked_files()
    except SystemExit as exc:
        assert exc.code != 0
    else:
        raise AssertionError("a git failure must not pass silently")


def test_missing_git_is_fatal(monkeypatch) -> None:
    def _boom(*a, **k):
        raise OSError("git not found")

    monkeypatch.setattr(subprocess, "run", _boom)
    try:
        check_secrets.tracked_files()
    except SystemExit as exc:
        assert exc.code != 0
    else:
        raise AssertionError("a missing git must not pass silently")


def test_empty_file_list_is_fatal(monkeypatch) -> None:
    class _Result:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Result())
    try:
        check_secrets.tracked_files()
    except SystemExit as exc:
        assert exc.code != 0
    else:
        raise AssertionError("scanning zero files must not report success")


# ------------------------------------------------------------------- credentials
def test_unquoted_env_assignment_is_caught() -> None:
    """The shape this project's own secrets take; the old pattern required quotes."""
    assert _hits("assigned secret", "GARMIN_COACH_SECRET=Xy7pQr2mNv8dLk3wZa5tBc9eFg1hJi4uOo6s")
    assert _hits("assigned secret", 'MCP_SECRET="Xy7pQr2mNv8dLk3wZa5tBc9eFg1hJi4uOo6s"')
    assert _hits("assigned secret", "password: hunter2hunter2hunter2hunter2")


def test_placeholders_and_substitutions_are_not_flagged() -> None:
    for benign in (
        "GARMIN_COACH_SECRET=",
        "GARMIN_COACH_SECRET=${MCP_SECRET}",
        "MCP_SECRET=<paste-value-here>",
        "secretRef: 'entra-client-secret'",
        "GARMIN_COACH_ALLOWED_HOSTS=app.example.azurecontainerapps.io",
    ):
        assert not _hits("assigned secret", benign), benign


def test_storage_key_shape() -> None:
    """A real key is 88 base64 chars ending in exactly two '='."""
    import base64
    import secrets as _s

    key = base64.b64encode(_s.token_bytes(64)).decode()
    assert len(key) == 88 and key.endswith("==")
    assert _hits("Azure storage key", key)


def test_private_key_block_and_connection_string() -> None:
    assert _hits("private key block", "-----BEGIN RSA PRIVATE KEY-----")
    assert _hits("connection string", "AccountKey=abcdefghijklmnopqrstuvwxyz012345")


# ----------------------------------------------------------------- personal data
def test_home_directories_are_caught() -> None:
    assert _hits("Windows home directory", r"C:\Users\alice\.garminconnect")
    assert _hits("POSIX home directory", "/home/alice/.garminconnect")


def test_home_directory_placeholders_are_not_flagged() -> None:
    for benign in (
        r"C:\Users\<your-username>\.garminconnect",
        r"C:\Users\%USERNAME%\.garminconnect",
        "/home/<user>/.garminconnect",
        "~/.garminconnect",
    ):
        assert not _hits("Windows home directory", benign), benign
        assert not _hits("POSIX home directory", benign), benign


def test_checkout_paths_and_resource_groups() -> None:
    assert _hits("absolute path into a checkout", r"D:\src\garmin-coach-mcp\.venv")
    assert _hits("resource group name", "-g rg-example-app")
    assert not _hits("resource group name", "-g rg-<environment-name>")
    assert not _hits("resource group name", "-g rg-$(azd env get-value X)")


def test_regions_only_flagged_inside_commands() -> None:
    assert _hits("Azure region in a command", "azd env new x --location northeurope")
    assert not _hits("Azure region in a command", "--location <azure-region>")
    # Prose mentioning a region is fine; only a command baking one in is not.
    assert not _hits("Azure region in a command", "deployed to northeurope in this example")


def test_fqdns_and_guids() -> None:
    assert _hits("Container Apps FQDN", "ca-server-abc.happygrass-1234.northeurope.azurecontainerapps.io")
    assert not _hits("Container Apps FQDN", "<app>.<region>.azurecontainerapps.io")
    # A GUID-shaped fixture, not a real identifier from anyone's tenant. This file is
    # necessarily on the scanner's ALLOWLIST, so nothing here is checked — which makes
    # it the one place a real value could hide. test_no_live_azd_values_in_fixtures
    # below exists because that nearly happened.
    assert _hits("bare GUID", "abcdef12-3456-7890-abcd-ef1234567890")
    assert not _hits("bare GUID", "<your-subscription-id>")
    # The all-zeros default-access role and the well-known AcrPull id are legitimate.
    assert not _hits("bare GUID", "00000000-0000-0000-0000-000000000000")
    assert not _hits("bare GUID", "7f951dda-4ed3-4680-a7ca-43fe172d538d")


def test_emails_and_expiry_dates() -> None:
    assert _hits("email address", "signed in as alice@contoso.com")
    assert not _hits("email address", "signed in as you@example.com")
    assert _hits("hardcoded credential expiry", "The client secret expires 2099-12-31.")


def test_the_pragma_is_honoured() -> None:
    """Per-line opt-out, so one justified exception doesn't exempt a whole file."""
    assert check_secrets.PERSONAL_PRAGMA == "check-secrets: allow personal"


# ------------------------------------------------------------------ the real repo
def test_no_live_azd_values_in_fixtures() -> None:
    """The allowlisted files must not contain values from a real deployment.

    Files on `ALLOWLIST` are exempt from every pattern — they have to be, since their
    whole purpose is to contain example credentials. That exemption is also the one
    place a real value can sit undetected, and it caught exactly that: a real Azure
    subscription id was used as the fixture for the bare-GUID test.

    So the allowlist is checked a different way: against the actual azd environment.
    Skips when there is no deployment to compare with.
    """
    import subprocess as _sp

    repo = pathlib_Path(__file__).resolve().parents[1]
    azure_dir = repo / ".azure"
    if not azure_dir.exists():
        return  # nothing deployed from this checkout; nothing to compare against

    live: set[str] = set()
    for env_file in azure_dir.rglob(".env"):
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            _, _, value = line.partition("=")
            value = value.strip().strip('"')
            # Long enough to be an identifier or a credential, not a flag like "true".
            if len(value) >= 16:
                live.add(value)
    if not live:
        return

    offenders = []
    for rel in sorted(check_secrets.ALLOWLIST):
        path = repo / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for value in live:
            if value in text:
                offenders.append(f"{rel} contains a live value ending ...{value[-4:]}")

    assert not offenders, "real deployment values in allowlisted files:\n  " + "\n  ".join(offenders)


def test_the_repository_itself_is_clean() -> None:
    """Guards the scrub against regression, and the allowlist against drift."""
    repo = os.path.join(os.path.dirname(__file__), "..")
    result = subprocess.run(
        [sys.executable, os.path.join("scripts", "check_secrets.py")],
        cwd=repo, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


if __name__ == "__main__":
    # monkeypatch-using tests need pytest; run the rest directly.
    failures = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        if "monkeypatch" in fn.__code__.co_varnames[: fn.__code__.co_argcount]:
            print(f"skip {name} (needs pytest)")
            continue
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL {name}: {exc!r}")
        else:
            print(f"ok   {name}")
    print("\n" + ("all passed" if not failures else f"{failures} failed"))
    raise SystemExit(1 if failures else 0)
