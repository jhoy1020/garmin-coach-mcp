"""Tests for the token-bucket rate limiter.

Two of these encode findings that are easy to "simplify" away later, so they are written
to fail loudly if someone does:

* the limiter key is the **rightmost** X-Forwarded-For entry, because uvicorn's
  ``forwarded_allow_ips="*"`` makes ``scope["client"]`` client-spoofable;
* eviction drops **full** buckets before depleted ones, because dropping a depleted one
  hands its owner a fresh allowance.

Run with pytest, or directly: `python tests/test_ratelimit.py`
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from garmin_coach_mcp import ratelimit  # noqa: E402


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ------------------------------------------------------------------- client_key
def _scope(*xff: str, client=("10.0.0.1", 1234)) -> dict:
    headers = [(b"x-forwarded-for", v.encode()) for v in xff]
    return {"headers": headers, "client": client}


def test_client_key_uses_the_rightmost_forwarded_entry() -> None:
    """The leftmost entry is written by the caller and is therefore worthless.

    uvicorn runs with always_trust, so scope["client"] is the leftmost value — meaning a
    caller can mint a fresh identity per request and defeat per-key limiting entirely.
    The rightmost entry is what the nearest proxy observed.
    """
    assert ratelimit.client_key(_scope("1.1.1.1, 2.2.2.2, 3.3.3.3")) == "3.3.3.3"
    assert ratelimit.client_key(_scope("attacker-supplied, 9.9.9.9")) == "9.9.9.9"


def test_client_key_handles_multiple_headers_and_ports() -> None:
    assert ratelimit.client_key(_scope("1.1.1.1", "2.2.2.2")) == "2.2.2.2"
    assert ratelimit.client_key(_scope("1.1.1.1, 4.4.4.4:5678")) == "4.4.4.4"
    assert ratelimit.client_key(_scope("[2001:db8::1]:443")) == "[2001:db8::1]"
    assert ratelimit.client_key(_scope("2001:db8::1")) == "2001:db8::1"


def test_client_key_falls_back_when_no_forwarded_header() -> None:
    assert ratelimit.client_key({"headers": [], "client": ("5.5.5.5", 1)}) == "5.5.5.5"
    assert ratelimit.client_key({"headers": [], "client": None}) == "?"
    assert ratelimit.client_key({}) == "?"


# ------------------------------------------------------------------ TokenBucket
def test_burst_then_denial() -> None:
    clock = _Clock()
    bucket = ratelimit.TokenBucket(rate_per_second=1, burst=5, clock=clock)
    assert all(bucket.allow("a") for _ in range(5))
    assert not bucket.allow("a")


def test_bucket_refills_over_time() -> None:
    clock = _Clock()
    bucket = ratelimit.TokenBucket(rate_per_second=2, burst=2, clock=clock)
    assert bucket.allow("a") and bucket.allow("a")
    assert not bucket.allow("a")
    clock.advance(1.0)  # 2 tokens/second
    assert bucket.allow("a") and bucket.allow("a")
    assert not bucket.allow("a")


def test_keys_are_independent() -> None:
    clock = _Clock()
    bucket = ratelimit.TokenBucket(rate_per_second=1, burst=1, clock=clock)
    assert bucket.allow("a")
    assert not bucket.allow("a")
    assert bucket.allow("b")


def test_bucket_store_is_bounded() -> None:
    clock = _Clock()
    bucket = ratelimit.TokenBucket(rate_per_second=1, burst=5, max_keys=32, clock=clock)
    for i in range(500):
        bucket.allow(f"key-{i}")
    assert len(bucket._buckets) <= 32


def test_eviction_prefers_full_buckets_over_depleted_ones() -> None:
    """A depleted bucket is the only record that someone is over their limit.

    Evicting it would reset their allowance — exactly what an attacker flooding the
    store with fresh keys is trying to cause.
    """
    clock = _Clock()
    bucket = ratelimit.TokenBucket(rate_per_second=0.0001, burst=3, max_keys=4, clock=clock)

    # Drain one key completely.
    for _ in range(3):
        assert bucket.allow("depleted")
    assert not bucket.allow("depleted")

    # Flood with fresh keys, each of which leaves a nearly-full bucket behind.
    for i in range(200):
        bucket.allow(f"filler-{i}")

    assert "depleted" in bucket._buckets, "the depleted bucket must survive eviction"
    assert not bucket.allow("depleted"), "the over-limit caller must stay over-limit"


# ---------------------------------------------------------------------- Limiter
def test_global_bucket_holds_even_against_fresh_keys() -> None:
    """The per-key bucket is fairness; the global bucket is the actual ceiling."""
    clock = _Clock()
    limiter = ratelimit.Limiter.build(
        per_key_rps=100, per_key_burst=100, global_rps=0.0001, global_burst=10, clock=clock
    )
    allowed = sum(1 for i in range(200) if limiter.allow(f"unique-key-{i}"))
    assert allowed == 10, f"global ceiling should cap at 10, got {allowed}"


def test_per_key_limit_applies_within_the_global_budget() -> None:
    clock = _Clock()
    limiter = ratelimit.Limiter.build(
        per_key_rps=0.0001, per_key_burst=2, global_rps=100, global_burst=100, clock=clock
    )
    assert limiter.allow("a") and limiter.allow("a")
    assert not limiter.allow("a")
    assert limiter.allow("b"), "one noisy caller must not exhaust another's allowance"


def test_shipped_defaults_permit_a_normal_handshake() -> None:
    """Guards against tuning the limits down to where real use breaks."""
    limiter = ratelimit.broker_limiter()
    assert all(limiter.allow("1.2.3.4") for _ in range(15))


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
