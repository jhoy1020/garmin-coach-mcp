"""Guards for the two ways a routine redeploy broke a working server.

1. entra_app.py looked up the Entra app by display name only. The real app had a
   different name, so it created a second, secret-less app and pointed the server at it.
2. deploy.py always seeded the Garmin token from the laptop, overwriting the server's
   live, self-refreshed token with an expired one. The share keeps no history.

Run with pytest, or directly: `python tests/test_deploy_safety.py`
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import deploy  # noqa: E402
import entra_app  # noqa: E402
import seed_token  # noqa: E402

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_older_local_token_does_not_overwrite_a_newer_remote_one() -> None:
    local = {"garmin_tokens.json": NOW - timedelta(days=100)}
    remote = {"garmin_tokens.json": NOW}
    assert seed_token.stale_uploads(local, remote) == ["garmin_tokens.json"]


def test_newer_local_token_may_replace_the_remote_one() -> None:
    local = {"garmin_tokens.json": NOW}
    remote = {"garmin_tokens.json": NOW - timedelta(days=1)}
    assert seed_token.stale_uploads(local, remote) == []


def test_unknown_remote_age_counts_as_newer() -> None:
    """Overwriting is unrecoverable; refusing only costs a --force."""
    assert seed_token.stale_uploads({"a.json": NOW}, {"a.json": None}) == ["a.json"]


def test_files_absent_on_the_server_are_fine_to_upload() -> None:
    assert seed_token.stale_uploads({"a.json": NOW}, {}) == []


def test_azure_timestamps_parse() -> None:
    assert seed_token._parse_time("2026-01-01T00:00:00+00:00") == NOW
    assert seed_token._parse_time("2026-01-01T00:00:00Z") == NOW
    assert seed_token._parse_time("Thu, 01 Jan 2026 00:00:00 GMT") == NOW
    assert seed_token._parse_time("") is None
    assert seed_token._parse_time(None) is None


def test_deploy_only_seeds_an_empty_share(monkeypatch=None) -> None:
    calls = []
    original_main, original_token_dir = seed_token.main, deploy.token_dir
    original_doctor = deploy.doctor.main

    class _Dir:
        def exists(self):
            return True

        def iterdir(self):
            return iter(["x"])

    try:
        seed_token.main = lambda argv: calls.append(argv) or 0
        deploy.seed_token.main = seed_token.main
        deploy.token_dir = lambda: _Dir()
        deploy.doctor.main = lambda argv: 0
        deploy.phase3(None)
    finally:
        seed_token.main = original_main
        deploy.seed_token.main = original_main
        deploy.token_dir = original_token_dir
        deploy.doctor.main = original_doctor
    assert calls == [["--only-if-empty"]]


def test_existing_client_id_is_reused_not_recreated() -> None:
    seen = []

    def fake_run_json(cmd, **_):
        seen.append(cmd)
        if cmd[:4] == ["az", "ad", "app", "show"]:
            return {"appId": "existing-app"}
        raise AssertionError(f"unexpected call {cmd}")

    original = entra_app.run_json
    entra_app.run_json = fake_run_json
    try:
        app = entra_app.find_or_create_app("Some Other Name", "existing-app")
    finally:
        entra_app.run_json = original
    assert app["appId"] == "existing-app"
    assert not any("create" in c for c in seen)


def test_unreadable_client_id_refuses_rather_than_creating() -> None:
    created = []

    def fake_run_json(cmd, **_):
        if "create" in cmd:
            created.append(cmd)
            return {"appId": "new"}
        return None

    original = entra_app.run_json
    entra_app.run_json = fake_run_json
    try:
        entra_app.find_or_create_app("Garmin Coach MCP", "gone-app")
    except SystemExit:
        pass
    else:
        raise AssertionError("expected the script to stop")
    finally:
        entra_app.run_json = original
    assert not created


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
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
