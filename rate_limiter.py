"""Thread-safe, memory-bounded token-bucket rate limiter for 5k-user traffic control."""

from __future__ import annotations

import ipaddress
import math
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass

DEFAULT_READ_RPM = 300
DEFAULT_AUTH_RPM = 60
DEFAULT_PROVISION_RPM = 30
MAX_TRACKED_BUCKETS = 50000
BUCKET_IDLE_TTL_SECONDS = 300.0


def _env_positive_int(name: str, default: int) -> int:
    """Parse a positive integer environment variable with fallback."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def is_trust_proxy_enabled() -> bool:
    """Return True when TRUST_PROXY is set to a truthy value."""
    return os.environ.get("TRUST_PROXY", "").strip().lower() in ("1", "true", "yes", "on")


def _parse_valid_ip(raw: str) -> ipaddress._BaseAddress | None:
    """Parse a raw IP string, returning an IPv4/IPv6 address or None if invalid."""
    candidate = raw.strip()
    if not candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


_INTERNAL_PROXY_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_internal_proxy_ip(ip: ipaddress._BaseAddress) -> bool:
    """Return True if ``ip`` belongs to a private/loopback/link-local proxy range."""
    return any(ip in net for net in _INTERNAL_PROXY_NETS if ip.version == net.version)


def extract_client_ip(
    headers: Mapping[str, str],
    remote_addr: str,
    trust_proxy: bool | None = None,
) -> str:
    """Extract the client IP, honoring proxy headers safely when TRUST_PROXY=1.

    Uses the rightmost non-internal validated IP in ``X-Forwarded-For`` so
    clients cannot spoof leftmost ``X-Forwarded-For`` entries to bypass rate limits.
    """
    use_proxy = is_trust_proxy_enabled() if trust_proxy is None else trust_proxy
    if use_proxy:
        lowered = {k.lower(): v for k, v in headers.items()}
        xff = lowered.get("x-forwarded-for", "").strip()
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            valid_ips = [ip for p in parts if (ip := _parse_valid_ip(p)) is not None]
            for ip in reversed(valid_ips):
                if not _is_internal_proxy_ip(ip):
                    return str(ip)
            if valid_ips:
                return str(valid_ips[-1])
        x_real_ip = lowered.get("x-real-ip", "").strip()
        parsed_real = _parse_valid_ip(x_real_ip)
        if parsed_real is not None:
            return str(parsed_real)
    parsed_remote = _parse_valid_ip(remote_addr or "")
    if parsed_remote is not None:
        return str(parsed_remote)
    return "127.0.0.1"


@dataclass
class _Bucket:
    """Token bucket state for a single (category, client_ip) key."""

    tokens: float
    last_refill: float
    last_seen: float


class RateLimiter:
    """Bounded in-memory token-bucket rate limiter with TTL eviction."""

    def __init__(
        self,
        read_rpm: int | None = None,
        auth_rpm: int | None = None,
        provision_rpm: int | None = None,
        max_buckets: int = MAX_TRACKED_BUCKETS,
        bucket_ttl: float = BUCKET_IDLE_TTL_SECONDS,
    ) -> None:
        """Initialize per-category rate limits (requests per minute)."""
        self.limits: dict[str, int] = {
            "read": read_rpm if read_rpm is not None else _env_positive_int("RATE_LIMIT_READ_RPM", DEFAULT_READ_RPM),
            "auth": auth_rpm if auth_rpm is not None else _env_positive_int("RATE_LIMIT_AUTH_RPM", DEFAULT_AUTH_RPM),
            "provision": (
                provision_rpm
                if provision_rpm is not None
                else _env_positive_int("RATE_LIMIT_PROVISION_RPM", DEFAULT_PROVISION_RPM)
            ),
        }
        self._max_buckets = max(100, max_buckets)
        self._bucket_ttl = max(10.0, bucket_ttl)
        self._lock = threading.Lock()
        self._buckets: OrderedDict[tuple[str, str], _Bucket] = OrderedDict()

    def _evict_stale_locked(self, now: float) -> None:
        """Evict expired or excess buckets (caller holds ``_lock``)."""
        while self._buckets:
            _, oldest = next(iter(self._buckets.items()))
            if (now - oldest.last_seen) > self._bucket_ttl or len(self._buckets) > self._max_buckets:
                self._buckets.popitem(last=False)
            else:
                break

    def check(self, category: str, client_ip: str) -> tuple[bool, int]:
        """Consume 1 token for ``(category, client_ip)``.

        Returns ``(allowed, retry_after_seconds)``.
        """
        rpm = self.limits.get(category, self.limits["read"])
        capacity = float(max(1, rpm))
        refill_per_sec = capacity / 60.0
        now = time.monotonic()
        key = (category, client_ip)

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _Bucket(tokens=capacity, last_refill=now, last_seen=now)
                self._buckets[key] = bucket
            else:
                elapsed = max(0.0, now - bucket.last_refill)
                bucket.tokens = min(capacity, bucket.tokens + elapsed * refill_per_sec)
                bucket.last_refill = now
                bucket.last_seen = now
                self._buckets.move_to_end(key)

            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                allowed = True
                retry_after = 0
            else:
                deficit = 1.0 - bucket.tokens
                retry_after = max(1, int(math.ceil(deficit / refill_per_sec)))
                allowed = False

            self._evict_stale_locked(now)
            return allowed, retry_after


class LockoutTracker:
    """Tracks failed invite/passcode attempts per IP and temporarily locks out abusers."""

    def __init__(
        self,
        max_failures: int = 5,
        lockout_seconds: float = 900.0,
        max_entries: int = 10000,
    ) -> None:
        """Initialize brute-force lockout parameters."""
        self._max_failures = max(2, max_failures)
        self._lockout_seconds = max(30.0, lockout_seconds)
        self._max_entries = max(100, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[int, float]] = OrderedDict()

    def check_locked(self, client_ip: str) -> tuple[bool, int]:
        """Return ``(is_locked, retry_after_seconds)`` for ``client_ip``."""
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(client_ip)
            if entry is None:
                return False, 0
            count, until = entry
            if until > now:
                return True, max(1, int(math.ceil(until - now)))
            if count >= self._max_failures and until <= now:
                self._entries.pop(client_ip, None)
            return False, 0

    def record_failure(self, client_ip: str) -> tuple[bool, int]:
        """Record a failed attempt; returns ``(now_locked, retry_after_seconds)``."""
        now = time.monotonic()
        with self._lock:
            count, until = self._entries.get(client_ip, (0, 0.0))
            if until > now:
                return True, max(1, int(math.ceil(until - now)))
            if until > 0.0 and until <= now:
                count = 0
            count += 1
            if count >= self._max_failures:
                new_until = now + self._lockout_seconds
                self._entries[client_ip] = (count, new_until)
                self._entries.move_to_end(client_ip)
                self._trim_locked()
                return True, int(math.ceil(self._lockout_seconds))
            self._entries[client_ip] = (count, 0.0)
            self._entries.move_to_end(client_ip)
            self._trim_locked()
            return False, 0

    def clear(self, client_ip: str) -> None:
        """Reset failure counter after successful authentication."""
        with self._lock:
            self._entries.pop(client_ip, None)

    def _trim_locked(self) -> None:
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
