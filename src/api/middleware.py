"""Lightweight HTTP middleware helpers: request IDs and token-bucket rate limiting."""

import math
import threading
import time
import uuid
from typing import Callable, Dict, Tuple


def make_request_id() -> str:
    """Returns a short, random request correlation identifier."""
    return uuid.uuid4().hex[:16]


class TokenBucketRateLimiter:
    """Thread-safe in-memory token bucket rate limiter with bounded memory.

    Each key (typically ``"<bucket>:<client_ip>"``) tracks its remaining token
    count, last refill timestamp, and window duration. Stale entries are pruned
    periodically and the oldest entries are evicted if the table reaches
    ``max_buckets`` so memory stays bounded under high-cardinality traffic.
    """

    def __init__(
        self,
        max_buckets: int = 10000,
        prune_interval: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_buckets = max(1, int(max_buckets))
        self._prune_interval = max(1.0, float(prune_interval))
        self._clock = clock
        self._lock = threading.Lock()
        # key -> (tokens, last_refill_monotonic, window_seconds)
        self._buckets: Dict[str, Tuple[float, float, float]] = {}
        self._last_prune = self._clock()

    def _prune_locked(self, now: float) -> None:
        stale_keys = [
            key
            for key, (_tokens, last_seen, window) in self._buckets.items()
            if (now - last_seen) >= max(window * 2.0, 60.0)
        ]
        for key in stale_keys:
            del self._buckets[key]
        self._last_prune = now

        if len(self._buckets) >= self._max_buckets:
            # Evict the oldest entries so we always have room for the incoming key.
            target_size = max(0, self._max_buckets // 2)
            excess = len(self._buckets) - target_size
            oldest = sorted(self._buckets.items(), key=lambda item: item[1][1])[:excess]
            for key, _entry in oldest:
                del self._buckets[key]

    def allow(self, key: str, limit: int, window_seconds: float) -> Tuple[bool, int]:
        """Consumes one token for ``key`` if available.

        Returns ``(allowed, retry_after_seconds)``. ``retry_after_seconds`` is
        0 when allowed and at least 1 when rejected.
        """
        if limit <= 0 or window_seconds <= 0:
            retry = max(1, int(math.ceil(window_seconds))) if window_seconds > 0 else 1
            return False, retry

        rate = float(limit) / float(window_seconds)
        with self._lock:
            now = self._clock()
            if (now - self._last_prune) >= self._prune_interval or len(self._buckets) >= self._max_buckets:
                self._prune_locked(now)

            entry = self._buckets.get(key)
            if entry is None:
                tokens = float(limit)
            else:
                prev_tokens, prev_time, _prev_window = entry
                elapsed = max(0.0, now - prev_time)
                tokens = min(float(limit), prev_tokens + elapsed * rate)

            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now, float(window_seconds))
                return True, 0

            self._buckets[key] = (tokens, now, float(window_seconds))
            retry_after = max(1, int(math.ceil((1.0 - tokens) / rate)))
            return False, retry_after

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._last_prune = self._clock()

    def bucket_count(self) -> int:
        with self._lock:
            return len(self._buckets)
