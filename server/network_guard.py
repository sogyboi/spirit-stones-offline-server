"""Reusable admission and request-size guards for the raw game listener.

This module deliberately has no dependency on ``server.py`` and does not open
or mutate sockets by itself.  A listener can therefore stage it first, verify
the policy in isolation, and integrate it during one controlled cutover.

The main pieces are:

* :class:`ConnectionLimiter` -- a nonblocking bound on active handlers;
* :class:`TokenBucketLimiter` -- a bounded, thread-safe per-IP request rate;
* :func:`read_bounded_http_request` -- strict header and body framing; and
* :class:`NetworkGuard` -- one admission point combining both limiters.

The defaults favor the small request bodies used by the original game while
leaving ample headroom for account and battle payloads.  They are intentionally
conservative for a 256 MiB Zima container.
"""

from __future__ import absolute_import

import os
import threading
import time


class NetworkGuardError(RuntimeError):
    """Base class for a request rejected before application dispatch."""


class ConnectionLimitExceeded(NetworkGuardError):
    """No handler permit was available without blocking the accept loop."""


class RateLimitExceeded(NetworkGuardError):
    """The peer's token bucket did not contain enough capacity."""


class RequestFramingError(NetworkGuardError):
    """HTTP header/body framing is malformed, incomplete, or unsupported."""


class RequestTooLarge(RequestFramingError):
    """A request exceeds the configured header or body cap."""


def _env_int(environ, name, default, minimum, maximum):
    raw = environ.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("%s must be an integer" % name) from exc
    if value < minimum or value > maximum:
        raise ValueError("%s must be between %d and %d" % (name, minimum, maximum))
    return value


def _env_float(environ, name, default, minimum, maximum):
    raw = environ.get(name)
    if raw in (None, ""):
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("%s must be a number" % name) from exc
    if value < minimum or value > maximum:
        raise ValueError("%s must be between %s and %s" % (name, minimum, maximum))
    return value


class NetworkGuardConfig(object):
    """Validated listener limits with safe production defaults.

    Environment overrides are explicit and bounded so a typo cannot silently
    remove a safety limit.  ``from_env`` accepts a mapping for deterministic
    tests and otherwise reads ``os.environ``.
    """

    DEFAULT_MAX_CONNECTIONS = 24
    DEFAULT_MAX_HEADER_BYTES = 16 * 1024
    DEFAULT_MAX_BODY_BYTES = 256 * 1024
    DEFAULT_REQUESTS_PER_SECOND = 4.0
    DEFAULT_REQUEST_BURST = 24
    DEFAULT_BUCKET_IDLE_SECONDS = 10 * 60.0
    DEFAULT_MAX_TRACKED_IPS = 4096

    def __init__(self, max_connections=DEFAULT_MAX_CONNECTIONS,
                 max_header_bytes=DEFAULT_MAX_HEADER_BYTES,
                 max_body_bytes=DEFAULT_MAX_BODY_BYTES,
                 requests_per_second=DEFAULT_REQUESTS_PER_SECOND,
                 request_burst=DEFAULT_REQUEST_BURST,
                 bucket_idle_seconds=DEFAULT_BUCKET_IDLE_SECONDS,
                 max_tracked_ips=DEFAULT_MAX_TRACKED_IPS):
        self.max_connections = int(max_connections)
        self.max_header_bytes = int(max_header_bytes)
        self.max_body_bytes = int(max_body_bytes)
        self.requests_per_second = float(requests_per_second)
        self.request_burst = int(request_burst)
        self.bucket_idle_seconds = float(bucket_idle_seconds)
        self.max_tracked_ips = int(max_tracked_ips)
        self._validate()

    def _validate(self):
        checks = (
            (1 <= self.max_connections <= 256, "max_connections"),
            (1024 <= self.max_header_bytes <= 128 * 1024, "max_header_bytes"),
            (0 <= self.max_body_bytes <= 16 * 1024 * 1024, "max_body_bytes"),
            (0.01 <= self.requests_per_second <= 1000.0, "requests_per_second"),
            (1 <= self.request_burst <= 10000, "request_burst"),
            (1.0 <= self.bucket_idle_seconds <= 24 * 60 * 60, "bucket_idle_seconds"),
            (16 <= self.max_tracked_ips <= 100000, "max_tracked_ips"),
        )
        invalid = [name for valid, name in checks if not valid]
        if invalid:
            raise ValueError("invalid network guard setting(s): %s" % ", ".join(invalid))

    @classmethod
    def from_env(cls, environ=None):
        env = os.environ if environ is None else environ
        return cls(
            max_connections=_env_int(env, "SPIRIT_MAX_CONNECTIONS", cls.DEFAULT_MAX_CONNECTIONS, 1, 256),
            max_header_bytes=_env_int(env, "SPIRIT_MAX_HEADER_BYTES", cls.DEFAULT_MAX_HEADER_BYTES, 1024, 128 * 1024),
            max_body_bytes=_env_int(env, "SPIRIT_MAX_BODY_BYTES", cls.DEFAULT_MAX_BODY_BYTES, 0, 16 * 1024 * 1024),
            requests_per_second=_env_float(env, "SPIRIT_REQUESTS_PER_SECOND", cls.DEFAULT_REQUESTS_PER_SECOND, 0.01, 1000.0),
            request_burst=_env_int(env, "SPIRIT_REQUEST_BURST", cls.DEFAULT_REQUEST_BURST, 1, 10000),
            bucket_idle_seconds=_env_float(env, "SPIRIT_BUCKET_IDLE_SECONDS", cls.DEFAULT_BUCKET_IDLE_SECONDS, 1.0, 24 * 60 * 60),
            max_tracked_ips=_env_int(env, "SPIRIT_MAX_TRACKED_IPS", cls.DEFAULT_MAX_TRACKED_IPS, 16, 100000),
        )

    def as_dict(self):
        return {
            "maxConnections": self.max_connections,
            "maxHeaderBytes": self.max_header_bytes,
            "maxBodyBytes": self.max_body_bytes,
            "requestsPerSecond": self.requests_per_second,
            "requestBurst": self.request_burst,
            "bucketIdleSeconds": self.bucket_idle_seconds,
            "maxTrackedIps": self.max_tracked_ips,
        }


class ConnectionPermit(object):
    """Idempotent connection lease returned by :class:`ConnectionLimiter`."""

    def __init__(self, owner):
        self._owner = owner
        self._released = False
        self._lock = threading.Lock()

    def release(self):
        with self._lock:
            if self._released:
                return False
            self._released = True
        self._owner._release()
        return True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.release()
        return False


class ConnectionLimiter(object):
    """Bound active handlers without ever blocking the socket accept loop."""

    def __init__(self, limit):
        limit = int(limit)
        if limit < 1:
            raise ValueError("connection limit must be positive")
        self.limit = limit
        self._semaphore = threading.BoundedSemaphore(limit)
        self._lock = threading.Lock()
        self._active = 0
        self._max_observed = 0
        self._rejected = 0

    def try_acquire(self):
        if not self._semaphore.acquire(blocking=False):
            with self._lock:
                self._rejected += 1
            return None
        with self._lock:
            self._active += 1
            self._max_observed = max(self._max_observed, self._active)
        return ConnectionPermit(self)

    def acquire(self):
        permit = self.try_acquire()
        if permit is None:
            raise ConnectionLimitExceeded("connection capacity is full")
        return permit

    def _release(self):
        with self._lock:
            if self._active <= 0:
                raise RuntimeError("connection permit accounting underflow")
            self._active -= 1
        self._semaphore.release()

    def snapshot(self):
        with self._lock:
            return {
                "limit": self.limit,
                "active": self._active,
                "maxObserved": self._max_observed,
                "rejected": self._rejected,
            }


class TokenBucketLimiter(object):
    """Thread-safe per-key token buckets with bounded idle state.

    ``clock`` must be monotonic.  It is injectable so refill and concurrent
    behavior can be tested without sleeping.
    """

    def __init__(self, rate, capacity, clock=None, idle_seconds=600.0,
                 max_entries=4096):
        self.rate = float(rate)
        self.capacity = float(capacity)
        self.clock = clock or time.monotonic
        self.idle_seconds = float(idle_seconds)
        self.max_entries = int(max_entries)
        if self.rate <= 0 or self.capacity < 1:
            raise ValueError("rate and capacity must be positive")
        if self.idle_seconds <= 0 or self.max_entries < 1:
            raise ValueError("idle_seconds and max_entries must be positive")
        self._lock = threading.Lock()
        self._buckets = {}

    @staticmethod
    def _key(value):
        text = str(value or "unknown").strip()
        return text[:128] or "unknown"

    def _prune(self, now):
        expired = [key for key, row in self._buckets.items()
                   if now - row[1] >= self.idle_seconds]
        for key in expired:
            self._buckets.pop(key, None)
        if len(self._buckets) < self.max_entries:
            return
        # Evict the least recently observed entry.  Sorting is bounded by
        # max_entries and happens only when the table is already full.
        oldest = min(self._buckets.items(), key=lambda item: item[1][1])[0]
        self._buckets.pop(oldest, None)

    def allow(self, key, cost=1.0):
        cost = float(cost)
        if cost <= 0 or cost > self.capacity:
            raise ValueError("cost must be positive and no greater than capacity")
        now = float(self.clock())
        bucket_key = self._key(key)
        with self._lock:
            row = self._buckets.get(bucket_key)
            if row is None:
                if len(self._buckets) >= self.max_entries:
                    self._prune(now)
                tokens, previous = self.capacity, now
            else:
                tokens, previous = row
                # A monotonic clock should not move backward.  Clamping makes
                # the guard fail closed if a faulty injected clock does.
                elapsed = max(0.0, now - previous)
                tokens = min(self.capacity, tokens + elapsed * self.rate)
            allowed = tokens >= cost
            if allowed:
                tokens -= cost
            self._buckets[bucket_key] = (tokens, now)
            return allowed

    def check(self, key, cost=1.0):
        if not self.allow(key, cost):
            raise RateLimitExceeded("request rate exceeded")

    def snapshot(self):
        with self._lock:
            return {"trackedKeys": len(self._buckets), "capacity": self.capacity,
                    "rate": self.rate}


class Admission(object):
    """Connection permit which records the normalized peer key."""

    def __init__(self, peer, permit):
        self.peer = peer
        self._permit = permit

    def release(self):
        return self._permit.release()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.release()
        return False


class NetworkGuard(object):
    """Combine per-IP rate admission with bounded active connections."""

    def __init__(self, config=None, clock=None):
        self.config = config or NetworkGuardConfig.from_env()
        self.connections = ConnectionLimiter(self.config.max_connections)
        self.rates = TokenBucketLimiter(
            self.config.requests_per_second,
            self.config.request_burst,
            clock=clock,
            idle_seconds=self.config.bucket_idle_seconds,
            max_entries=self.config.max_tracked_ips,
        )
        # Keep only process-local aggregate outcome totals.  The rate limiter
        # necessarily owns private peer-key buckets, but diagnostics must not
        # retain or expose those keys.
        self._admission_lock = threading.Lock()
        self._admitted = 0
        self._rate_rejected = 0
        self._capacity_rejected = 0

    def admit(self, peer_ip):
        peer = TokenBucketLimiter._key(peer_ip)
        try:
            self.rates.check(peer)
        except RateLimitExceeded:
            with self._admission_lock:
                self._rate_rejected += 1
            raise
        try:
            permit = self.connections.acquire()
        except ConnectionLimitExceeded:
            with self._admission_lock:
                self._capacity_rejected += 1
            raise
        with self._admission_lock:
            self._admitted += 1
        return Admission(peer, permit)

    def snapshot(self):
        """Return aggregate pressure diagnostics without peer identities."""
        with self._admission_lock:
            admissions = {
                "accepted": self._admitted,
                "rateRejected": self._rate_rejected,
                "capacityRejected": self._capacity_rejected,
            }
        return {
            "admissions": admissions,
            "connections": self.connections.snapshot(),
            "rateLimit": self.rates.snapshot(),
        }


def parse_content_length(header_bytes, max_body_bytes):
    """Return a strict Content-Length or zero when the header is absent.

    Multiple Content-Length fields are rejected, even when equal, to keep the
    raw listener's framing unambiguous.  Transfer-Encoding is unsupported by
    the original client and rejected to avoid request-smuggling ambiguity.
    """

    if not isinstance(header_bytes, (bytes, bytearray)):
        raise TypeError("header_bytes must be bytes")
    values = []
    lines = bytes(header_bytes).split(b"\r\n")
    for line in lines[1:]:
        if not line:
            continue
        if b":" not in line:
            raise RequestFramingError("malformed HTTP header")
        name, value = line.split(b":", 1)
        lowered = name.strip().lower()
        if lowered == b"transfer-encoding":
            raise RequestFramingError("Transfer-Encoding is not supported")
        if lowered == b"content-length":
            values.append(value.strip())
    if len(values) > 1:
        raise RequestFramingError("multiple Content-Length fields")
    if not values:
        return 0
    raw = values[0]
    if not raw or not raw.isdigit():
        raise RequestFramingError("invalid Content-Length")
    length = int(raw)
    if length > int(max_body_bytes):
        raise RequestTooLarge("request body exceeds configured limit")
    return length


def read_bounded_http_request(sock, config=None, chunk_size=4096):
    """Read exactly one bounded Content-Length-framed HTTP/1.x request.

    The caller remains responsible for setting a socket/TLS deadline before
    calling.  Bytes received after the declared body are not returned; the
    production listener closes every connection after one response.
    """

    policy = config or NetworkGuardConfig.from_env()
    chunk_size = max(1, min(int(chunk_size), policy.max_header_bytes))
    data = bytearray()
    marker = b"\r\n\r\n"
    while marker not in data:
        if len(data) >= policy.max_header_bytes:
            raise RequestTooLarge("request header exceeds configured limit")
        chunk = sock.recv(min(chunk_size, policy.max_header_bytes - len(data)))
        if not chunk:
            raise RequestFramingError("connection closed before complete headers")
        data.extend(chunk)
    header, body = bytes(data).split(marker, 1)
    # The cap includes the CRLF terminator to make the bound exact.
    if len(header) + len(marker) > policy.max_header_bytes:
        raise RequestTooLarge("request header exceeds configured limit")
    content_length = parse_content_length(header, policy.max_body_bytes)
    if len(body) > content_length:
        body = body[:content_length]
    while len(body) < content_length:
        chunk = sock.recv(min(chunk_size, content_length - len(body)))
        if not chunk:
            raise RequestFramingError("connection closed before complete body")
        body += chunk
    return header + marker + body
