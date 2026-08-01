"""In-process rate limiting for the unauthenticated endpoints.

The OAuth broker's routes (`/register`, `/authorize`, `/token`, `/oauth/callback`) have
to answer without credentials — they are how a caller *becomes* authenticated — and the
Entra token-validation branch is reachable by anyone who sends an Authorization header.
Those are the only places a stranger can make this server do work, so those are the
places that need a ceiling.

Deliberately stdlib-only and in-process. This server runs as a single replica for one
person; a shared store would add a dependency and a failure mode to protect a workload
that does not need either. The trade is that limits reset on restart and would not be
shared across replicas — if `maxReplicas` ever rises above 1, revisit this.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

# Generous enough that a real MCP session handshake never trips them, low enough that a
# script hammering /register gets cut off quickly.
BROKER_PER_KEY_BURST = 20
BROKER_PER_KEY_RPS = 1.0
BROKER_GLOBAL_BURST = 120
BROKER_GLOBAL_RPS = 10.0

# Tighter, because this is the branch that can reach out to Entra's JWKS endpoint.
ENTRA_PER_KEY_BURST = 10
ENTRA_PER_KEY_RPS = 0.5
ENTRA_GLOBAL_BURST = 30
ENTRA_GLOBAL_RPS = 2.0


def _parse_host(host_port: str) -> str:
    """Strip a port from `1.2.3.4:5678` or `[::1]:5678`, leaving the address."""
    host_port = host_port.strip()
    if host_port.startswith("["):
        end = host_port.find("]")
        return host_port[: end + 1] if end != -1 else host_port
    # Only strip when there is exactly one colon; more than one means bare IPv6.
    if host_port.count(":") == 1:
        return host_port.rsplit(":", 1)[0]
    return host_port


def client_key(scope: dict[str, Any]) -> str:
    """A best-effort identifier for the caller.

    Uses the **rightmost** `X-Forwarded-For` entry, not the leftmost, and not
    ``scope["client"]``.

    This is the whole subtlety of this module. Container Apps terminates TLS and proxies,
    so `serve()` runs uvicorn with ``forwarded_allow_ips="*"``. That sets uvicorn's
    ``always_trust``, and its ``get_trusted_client_address`` then returns
    ``x_forwarded_for_hosts[0]`` — the *leftmost* entry. Each proxy appends to
    X-Forwarded-For, so the leftmost value is whatever the original caller wrote, and
    ``scope["client"]`` is therefore attacker-controlled: a caller can put a fresh fake
    address on every request and get a fresh bucket each time.

    The rightmost entry is the address the nearest proxy actually observed, which is the
    closest thing to a real identity available here. It is still not authoritative — this
    is why the global bucket, not the per-key one, is the real ceiling.
    """
    values: list[str] = []
    for raw_name, raw_value in scope.get("headers") or []:
        if raw_name.lower() == b"x-forwarded-for":
            try:
                values.append(raw_value.decode("latin-1"))
            except Exception:  # noqa: BLE001
                continue
    if values:
        parts = [p for p in ",".join(values).split(",") if p.strip()]
        if parts:
            return _parse_host(parts[-1])

    client = scope.get("client")
    if isinstance(client, (list, tuple)) and client:
        return str(client[0])
    return "?"


class TokenBucket:
    """A classic token bucket, bounded so the bucket store can't itself be a leak."""

    def __init__(
        self,
        *,
        rate_per_second: float,
        burst: int,
        max_keys: int = 1024,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate = float(rate_per_second)
        self.burst = int(burst)
        self.max_keys = int(max_keys)
        self._clock = clock
        self._lock = threading.Lock()
        # key -> [tokens, last_seen]
        self._buckets: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        with self._lock:
            now = self._clock()
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = [float(self.burst), now]
                self._buckets[key] = bucket
                self._evict_locked()
            else:
                elapsed = now - bucket[1]
                bucket[0] = min(float(self.burst), bucket[0] + elapsed * self.rate)
                bucket[1] = now

            if bucket[0] >= 1.0:
                bucket[0] -= 1.0
                return True
            return False

    def _evict_locked(self) -> None:
        """Drop buckets once over the ceiling, full ones first.

        Eviction order is a security property, not housekeeping. A *full* bucket is
        indistinguishable from no bucket at all — recreating it costs the attacker
        nothing — so discarding those loses no information. A *depleted* bucket is the
        only record that some caller is over their limit, and evicting it would hand
        them a fresh allowance. That is precisely the eviction an attacker would want to
        provoke by flooding the store with fresh keys, so it must be the last resort.
        """
        if len(self._buckets) <= self.max_keys:
            return
        over = len(self._buckets) - self.max_keys
        full = [k for k, b in self._buckets.items() if b[0] >= self.burst]
        for key in full[:over]:
            self._buckets.pop(key, None)
        over = len(self._buckets) - self.max_keys
        if over > 0:
            oldest = sorted(self._buckets.items(), key=lambda kv: kv[1][1])
            for key, _ in oldest[:over]:
                self._buckets.pop(key, None)


class Limiter:
    """A global ceiling plus a per-key allowance.

    The global bucket is the one that actually holds: no amount of header rewriting gets
    around it. The per-key bucket exists so one noisy caller doesn't consume the global
    allowance on its own — it is fairness, not enforcement, because the key is spoofable
    (see `client_key`).
    """

    def __init__(self, *, global_bucket: TokenBucket, per_key: TokenBucket) -> None:
        self._global = global_bucket
        self._per_key = per_key

    def allow(self, key: str) -> bool:
        # Global first: it is the limit that means something, and checking it first
        # means a flood of spoofed keys can't skip it.
        if not self._global.allow("*"):
            return False
        return self._per_key.allow(key)

    @classmethod
    def build(
        cls,
        *,
        per_key_rps: float,
        per_key_burst: int,
        global_rps: float,
        global_burst: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> "Limiter":
        return cls(
            global_bucket=TokenBucket(
                rate_per_second=global_rps, burst=global_burst, max_keys=4, clock=clock
            ),
            per_key=TokenBucket(
                rate_per_second=per_key_rps, burst=per_key_burst, clock=clock
            ),
        )


def broker_limiter(clock: Callable[[], float] = time.monotonic) -> Limiter:
    return Limiter.build(
        per_key_rps=BROKER_PER_KEY_RPS,
        per_key_burst=BROKER_PER_KEY_BURST,
        global_rps=BROKER_GLOBAL_RPS,
        global_burst=BROKER_GLOBAL_BURST,
        clock=clock,
    )


def entra_limiter(clock: Callable[[], float] = time.monotonic) -> Limiter:
    return Limiter.build(
        per_key_rps=ENTRA_PER_KEY_RPS,
        per_key_burst=ENTRA_PER_KEY_BURST,
        global_rps=ENTRA_GLOBAL_RPS,
        global_burst=ENTRA_GLOBAL_BURST,
        clock=clock,
    )
