"""Tests for the startup guards in `config.py`.

These exist because every one of them protects against a configuration that *looks*
fine, deploys cleanly, and is quietly insecure. A comment in a template cannot stop an
operator from setting an env var; refusing to start can.

Run with pytest, or directly: `python tests/test_config_guards.py`
"""

from __future__ import annotations

import contextlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from garmin_coach_mcp import config  # noqa: E402

SECRET = "a-secret-that-is-comfortably-long-enough-to-pass"
BROKER_SECRET = "a-broker-signing-secret-long-enough-to-pass"
TENANT = "11111111-1111-1111-1111-111111111111"
CLIENT = "22222222-2222-2222-2222-222222222222"
OID = "33333333-3333-3333-3333-333333333333"

_MANAGED = [
    "GARMIN_COACH_TRANSPORT", "GARMIN_COACH_SECRET", "GARMIN_COACH_ACCESS_LOG",
    "GARMIN_COACH_TENANT_ID", "GARMIN_COACH_CLIENT_ID", "GARMIN_COACH_ALLOWED_OIDS",
    "GARMIN_COACH_PUBLIC_URL", "GARMIN_COACH_ENTRA_CLIENT_SECRET",
    "GARMIN_COACH_BROKER_SECRET", "GARMIN_COACH_ALLOWED_REDIRECT_HOSTS",
    "GARMIN_COACH_ALLOW_ANY_REDIRECT_HOST", "GARMIN_COACH_READONLY", "GARMIN_COACH_PORT",
]


@contextlib.contextmanager
def env(**overrides):
    """Run with exactly the given GARMIN_COACH_* vars set, restoring afterwards."""
    saved = {k: os.environ.get(k) for k in _MANAGED}
    for k in _MANAGED:
        os.environ.pop(k, None)
    for k, v in overrides.items():
        if v is not None:
            os.environ[k] = v
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _entra(**extra):
    base = {
        "GARMIN_COACH_TENANT_ID": TENANT,
        "GARMIN_COACH_CLIENT_ID": CLIENT,
        "GARMIN_COACH_ALLOWED_OIDS": OID,
        "GARMIN_COACH_PUBLIC_URL": "https://coach.example.com",
    }
    base.update(extra)
    return base


def _refuses(fn) -> bool:
    try:
        fn()
    except config.ConfigError:
        return True
    return False


# ------------------------------------------------- access log x shared secret
def test_access_log_with_a_shared_secret_is_refused() -> None:
    """uvicorn logs the full request line, and the secret can be in the path."""
    with env(GARMIN_COACH_TRANSPORT="http", GARMIN_COACH_SECRET=SECRET,
             GARMIN_COACH_ACCESS_LOG="true"):
        assert _refuses(config.load_settings)


def test_access_log_without_a_secret_is_fine() -> None:
    """With Entra-only auth no credential travels in the URL, so logging is safe."""
    with env(GARMIN_COACH_TRANSPORT="http", GARMIN_COACH_ACCESS_LOG="true", **_entra()):
        assert config.load_settings().access_log is True


def test_secret_without_access_log_is_fine() -> None:
    with env(GARMIN_COACH_TRANSPORT="http", GARMIN_COACH_SECRET=SECRET):
        settings = config.load_settings()
        assert settings.secret == SECRET and settings.access_log is False


def test_the_guard_is_http_only() -> None:
    """On stdio nothing listens, so there is no request line to leak."""
    with env(GARMIN_COACH_TRANSPORT="stdio", GARMIN_COACH_SECRET=SECRET,
             GARMIN_COACH_ACCESS_LOG="true"):
        assert config.load_settings().transport == config.STDIO


# ------------------------------------------------------------------ public URL
def test_public_url_must_be_https() -> None:
    with env(GARMIN_COACH_TRANSPORT="http", **_entra(GARMIN_COACH_PUBLIC_URL="http://coach.example.com")):
        assert _refuses(config.load_settings)


def test_public_url_allows_http_on_loopback() -> None:
    with env(GARMIN_COACH_TRANSPORT="http", **_entra(GARMIN_COACH_PUBLIC_URL="http://localhost:8080")):
        assert config.load_settings().oauth is not None


def test_public_url_rejects_query_and_fragment() -> None:
    for bad in ("https://coach.example.com?x=1", "https://coach.example.com#frag"):
        with env(GARMIN_COACH_TRANSPORT="http", **_entra(GARMIN_COACH_PUBLIC_URL=bad)):
            assert _refuses(config.load_settings), bad


# --------------------------------------------------------- redirect wildcard
def test_wildcard_redirect_hosts_needs_a_second_explicit_opt_in() -> None:
    """`*` re-opens the code-phishing path the allowlist exists to close."""
    with env(GARMIN_COACH_TRANSPORT="http",
             GARMIN_COACH_ENTRA_CLIENT_SECRET="entra-secret",
             GARMIN_COACH_BROKER_SECRET=BROKER_SECRET,
             GARMIN_COACH_ALLOWED_REDIRECT_HOSTS="*",
             **_entra()):
        settings = config.load_settings()
        assert _refuses(lambda: config.load_broker(settings))


def test_wildcard_redirect_hosts_is_allowed_with_the_opt_in() -> None:
    with env(GARMIN_COACH_TRANSPORT="http",
             GARMIN_COACH_ENTRA_CLIENT_SECRET="entra-secret",
             GARMIN_COACH_BROKER_SECRET=BROKER_SECRET,
             GARMIN_COACH_ALLOWED_REDIRECT_HOSTS="*",
             GARMIN_COACH_ALLOW_ANY_REDIRECT_HOST="1",
             **_entra()):
        broker = config.load_broker(config.load_settings())
        assert "*" in broker.allowed_redirect_hosts


# ------------------------------------------------------------ existing guards
def test_partial_entra_config_is_refused() -> None:
    with env(GARMIN_COACH_TRANSPORT="http", GARMIN_COACH_TENANT_ID=TENANT,
             GARMIN_COACH_SECRET=SECRET):
        assert _refuses(config.load_settings)


def test_empty_oid_allowlist_is_refused() -> None:
    with env(GARMIN_COACH_TRANSPORT="http", **_entra(GARMIN_COACH_ALLOWED_OIDS=" , ")):
        assert _refuses(config.load_settings)


def test_broker_secrets_are_required_and_length_checked() -> None:
    with env(GARMIN_COACH_TRANSPORT="http", **_entra()):
        settings = config.load_settings()
        assert _refuses(lambda: config.load_broker(settings))

    with env(GARMIN_COACH_TRANSPORT="http",
             GARMIN_COACH_ENTRA_CLIENT_SECRET="entra-secret",
             GARMIN_COACH_BROKER_SECRET="too-short",
             **_entra()):
        settings = config.load_settings()
        assert _refuses(lambda: config.load_broker(settings))


def test_http_with_no_credential_at_all_is_refused() -> None:
    with env(GARMIN_COACH_TRANSPORT="http"):
        assert _refuses(config.load_settings)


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
