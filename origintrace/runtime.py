"""Per-run network policy shared by HTTP, DNS and TLS helpers.

The CLI configures one :class:`NetworkPolicy` for a scan. Modules read it lazily
so a library caller can enable a proxy, jitter, rate limiting or a short-lived
cache without threading another argument through every function.

The policy is process-global on purpose. A scan is a single logical operation,
and passing the same five network knobs into every source, validator and probe
would make the public functions harder to use than the tool itself. Tests use the
default policy (no proxy, no delay, no cache), so the offline suite is unchanged.
"""

from __future__ import annotations

import random
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Dict, Iterator, Optional, Tuple


@dataclass(frozen=True)
class NetworkPolicy:
    """How outbound work should behave for the current scan."""

    #: Do not send requests to the target or candidates. Third-party passive
    #: sources and DNS lookups are still allowed.
    passive: bool = False

    #: Explicit HTTP proxy, e.g. ``http://127.0.0.1:8080``. ``trust_env`` stays
    #: disabled so a system proxy cannot silently answer for the target.
    proxy: str = ""

    #: Extra random delay in seconds before each request (0 disables).
    jitter: float = 0.0

    #: Maximum requests per second across the process (0 disables).
    rate_limit: float = 0.0

    #: In-process DNS/HTTP cache lifetime in seconds (0 disables).
    cache_ttl: float = 0.0

    #: Optional override for third-party source requests.
    source_timeout: float = 0.0

    #: Optional override for the User-Agent header.
    user_agent: str = ""


_POLICY_LOCK = threading.RLock()
_POLICY = NetworkPolicy()


class _Limiter:
    """Thread-safe request pacing with optional jitter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next = 0.0
        self._interval = 0.0
        self._jitter = 0.0

    def configure(self, rate_limit: float, jitter: float) -> None:
        with self._lock:
            self._interval = 1.0 / rate_limit if rate_limit > 0 else 0.0
            self._jitter = max(0.0, jitter)
            self._next = 0.0

    def wait(self) -> None:
        with self._lock:
            if self._interval <= 0 and self._jitter <= 0:
                return
            now = time.monotonic()
            target = max(now, self._next)
            self._next = target + self._interval
            delay = target - now
        if self._jitter:
            delay += random.uniform(0.0, self._jitter)
        if delay > 0:
            time.sleep(delay)


_LIMITER = _Limiter()


def current() -> NetworkPolicy:
    """Return the active policy."""
    with _POLICY_LOCK:
        return _POLICY


def configure(**changes) -> NetworkPolicy:
    """Update the active policy and reset the pacing clock.

    Unknown keys raise ``TypeError`` through :func:`dataclasses.replace`, which
    catches a typo in CLI wiring instead of silently ignoring it.
    """
    global _POLICY
    with _POLICY_LOCK:
        previous = _POLICY
        _POLICY = replace(_POLICY, **changes)
        _LIMITER.configure(_POLICY.rate_limit, _POLICY.jitter)
        clear_cache()
        return previous


@contextmanager
def using(**changes) -> Iterator[NetworkPolicy]:
    """Temporarily apply a policy and restore the previous one afterwards."""
    previous = configure(**changes)
    try:
        yield current()
    finally:
        configure(**{
            "passive": previous.passive,
            "proxy": previous.proxy,
            "jitter": previous.jitter,
            "rate_limit": previous.rate_limit,
            "cache_ttl": previous.cache_ttl,
            "source_timeout": previous.source_timeout,
            "user_agent": previous.user_agent,
        })


def reset() -> None:
    """Restore the default policy (used by tests and long-lived callers)."""
    configure(
        passive=False,
        proxy="",
        jitter=0.0,
        rate_limit=0.0,
        cache_ttl=0.0,
        source_timeout=0.0,
        user_agent="",
    )


def wait() -> None:
    """Apply rate limiting and jitter before one outbound request."""
    _LIMITER.wait()


#: Small process-local cache. Values are opaque; callers decide how to copy.
_CACHE: Dict[Tuple[object, ...], Tuple[float, object]] = {}
_CACHE_LOCK = threading.Lock()


def cache_get(key: Tuple[object, ...]):
    ttl = current().cache_ttl
    if ttl <= 0:
        return None
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if not entry:
            return None
        stored, value = entry
        if time.monotonic() - stored > ttl:
            _CACHE.pop(key, None)
            return None
        return value


def cache_set(key: Tuple[object, ...], value) -> None:
    if current().cache_ttl <= 0:
        return
    with _CACHE_LOCK:
        _CACHE[key] = (time.monotonic(), value)


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()
