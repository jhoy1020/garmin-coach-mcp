"""Tests for the shared-secret gate in front of the hosted transport.

This is the only thing between the public internet and a Garmin account, so the
behaviour worth pinning down is the negative case: an unauthenticated request must
get a bare 404, and must not reach the MCP application at all.

Run with pytest, or directly: `python tests/test_http_gate.py`
"""

from __future__ import annotations

import os
import sys

# Import the package before it can read a stray GARMIN_COACH_* from the shell.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from starlette.testclient import TestClient  # noqa: E402

from garmin_coach_mcp import config, http_app  # noqa: E402

SECRET = "test-secret-that-is-long-enough-to-pass-validation"


class _StubMCP:
    """Stands in for FastMCP so the gate can be tested without a Garmin token.

    The real streamable-HTTP app needs a running session manager; what matters here
    is only whether a request is handed through, so the stub records that fact.
    """

    def __init__(self) -> None:
        self.reached: list[str] = []

    def streamable_http_app(self):
        async def app(scope, receive, send):
            if scope["type"] == "lifespan":
                message = await receive()
                assert message["type"] == "lifespan.startup"
                await send({"type": "lifespan.startup.complete"})
                message = await receive()
                await send({"type": "lifespan.shutdown.complete"})
                return
            self.reached.append(scope["path"])
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain")],
            })
            await send({"type": "http.response.body", "body": b"inner"})

        return app


def _client() -> tuple[TestClient, _StubMCP]:
    stub = _StubMCP()
    return TestClient(http_app.build_app(stub, SECRET)), stub


def test_health_requires_the_secret() -> None:
    """An endpoint answering before auth turns an anonymous host into an identifiable
    one — exactly what an internet-wide scan for this software would look for."""
    client, stub = _client()
    with client:
        assert client.get("/healthz").status_code == 404
        authed = client.get(f"/{SECRET}/healthz")
        assert authed.status_code == 200
        assert authed.json() == {"status": "ok"}
        bearer = client.get("/healthz", headers={"Authorization": f"Bearer {SECRET}"})
        assert bearer.status_code == 200
    assert stub.reached == [], "health check must not reach the MCP app"


def test_secret_in_path_is_stripped_before_the_app_sees_it() -> None:
    client, stub = _client()
    with client:
        response = client.get(f"/{SECRET}/mcp")
    assert response.status_code == 200
    # The wrapped app registered '/mcp' and must see exactly that.
    assert stub.reached == ["/mcp"]


def test_bearer_token_is_accepted() -> None:
    client, stub = _client()
    with client:
        response = client.get("/mcp", headers={"Authorization": f"Bearer {SECRET}"})
    assert response.status_code == 200
    assert stub.reached == ["/mcp"]


def test_no_credential_is_a_404_not_a_401() -> None:
    client, stub = _client()
    with client:
        response = client.get("/mcp")
    # 401 would confirm to a scanner that the endpoint exists and just needs a key.
    assert response.status_code == 404
    assert stub.reached == []


def test_wrong_secret_is_rejected() -> None:
    client, stub = _client()
    with client:
        assert client.get("/wrong-secret-entirely/mcp").status_code == 404
        assert client.get("/mcp", headers={"Authorization": "Bearer nope"}).status_code == 404
    assert stub.reached == []


def test_partial_secret_prefix_is_rejected() -> None:
    """A path starting with the first half of the secret must not slip through."""
    client, stub = _client()
    with client:
        assert client.get(f"/{SECRET[: len(SECRET) // 2]}/mcp").status_code == 404
    assert stub.reached == []


def test_secret_with_appended_characters_is_rejected() -> None:
    """Matching on the whole path segment, not a prefix, is what stops this."""
    client, stub = _client()
    with client:
        assert client.get(f"/{SECRET}EXTRA/mcp").status_code == 404
    assert stub.reached == []


def test_non_ascii_path_is_a_404_not_a_500() -> None:
    """hmac.compare_digest raises TypeError on non-ASCII str.

    Comparing str rather than bytes turned any request for a path with an accented
    character into an unhandled 500 — which tells a scanner a Python app is here, the
    one thing the 404 above is for.
    """
    client, stub = _client()
    with client:
        assert client.get("/é/mcp").status_code == 404
        # Sent as raw bytes: a real client can put any byte in a header, and the gate
        # decodes it as latin-1, so this is the header equivalent of the path above.
        assert client.get(
            "/mcp", headers={"Authorization": "Bearer é".encode("latin-1")}
        ).status_code == 404
    assert stub.reached == []


def test_security_headers_are_present() -> None:
    client, _ = _client()
    with client:
        for response in (client.get("/mcp"), client.get(f"/{SECRET}/mcp")):
            assert response.headers["strict-transport-security"].startswith("max-age=")
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["referrer-policy"] == "no-referrer"


def test_http_transport_requires_a_secret() -> None:
    env = {"GARMIN_COACH_TRANSPORT": "http"}
    old = {k: os.environ.get(k) for k in ("GARMIN_COACH_TRANSPORT", "GARMIN_COACH_SECRET")}
    os.environ.pop("GARMIN_COACH_SECRET", None)
    os.environ.update(env)
    try:
        raised = False
        try:
            config.load_settings()
        except config.ConfigError:
            raised = True
        assert raised, "http transport without a secret must refuse to start"

        os.environ["GARMIN_COACH_SECRET"] = "too-short"
        raised = False
        try:
            config.load_settings()
        except config.ConfigError:
            raised = True
        assert raised, "a short secret must be refused"
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_stdio_is_the_default() -> None:
    old = os.environ.pop("GARMIN_COACH_TRANSPORT", None)
    try:
        assert config.load_settings().transport == config.STDIO
    finally:
        if old is not None:
            os.environ["GARMIN_COACH_TRANSPORT"] = old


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
