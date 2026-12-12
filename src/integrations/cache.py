"""Thread-safe per-run inventory cache for provider connectors.

Multiple check modules for the same provider often read the same upstream
inventory endpoints (such as Entra `/users`, GitHub `/orgs/{org}/repos`, or
Cloudflare `/zones`). Sharing a `ProviderInventoryCache` within a single run
deduplicates concurrent and sequential fetches for identical `(provider, key)`
pairs without persisting vendor responses across runs.
"""

import threading
from typing import Any, Callable, Dict, Optional, Tuple, TypeVar

T = TypeVar("T")


class _InFlight:
    """Single-flight coordination state for one active fetch."""

    __slots__ = ("event", "value", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.value: Any = None
        self.error: Optional[BaseException] = None


class ScopedProviderCache:
    """Provider-bound view over a shared `ProviderInventoryCache`."""

    __slots__ = ("_cache", "_provider")

    def __init__(self, cache: "ProviderInventoryCache", provider: str) -> None:
        self._cache = cache
        self._provider = str(provider)

    @property
    def provider(self) -> str:
        return self._provider

    def get_or_fetch(self, key: str, loader: Callable[[], T]) -> T:
        return self._cache.get_or_fetch(self._provider, key, loader)

    def has(self, key: str) -> bool:
        return self._cache.has(self._provider, key)

    def invalidate(self, key: Optional[str] = None) -> int:
        return self._cache.invalidate(self._provider, key)


class ProviderInventoryCache:
    """Thread-safe cache with single-flight deduplication per `(provider, key)`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: Dict[Tuple[str, str], Any] = {}
        self._inflight: Dict[Tuple[str, str], _InFlight] = {}
        self._hits = 0
        self._misses = 0
        self._errors = 0

    def get_or_fetch(self, provider: str, key: str, loader: Callable[[], T]) -> T:
        """Return a cached value for `(provider, key)` or call `loader()` once.

        Concurrent callers requesting the same `(provider, key)` while a fetch
        is already in progress wait for the active fetch rather than issuing
        duplicate vendor requests. Failed fetches are never cached.
        """
        cache_key = (str(provider), str(key))
        with self._lock:
            if cache_key in self._entries:
                self._hits += 1
                return self._entries[cache_key]
            flight = self._inflight.get(cache_key)
            if flight is not None:
                is_owner = False
            else:
                flight = _InFlight()
                self._inflight[cache_key] = flight
                self._misses += 1
                is_owner = True

        if not is_owner:
            flight.event.wait()
            if flight.error is not None:
                raise flight.error
            with self._lock:
                self._hits += 1
            return flight.value

        try:
            value = loader()
        except BaseException as exc:
            with self._lock:
                self._errors += 1
                flight.error = exc
                self._inflight.pop(cache_key, None)
            flight.event.set()
            raise

        with self._lock:
            self._entries[cache_key] = value
            flight.value = value
            self._inflight.pop(cache_key, None)
        flight.event.set()
        return value

    def has(self, provider: str, key: str) -> bool:
        """Return True when `(provider, key)` is currently cached."""
        cache_key = (str(provider), str(key))
        with self._lock:
            return cache_key in self._entries

    def for_provider(self, provider: str) -> ScopedProviderCache:
        """Return a lightweight view bound to `provider`."""
        return ScopedProviderCache(self, provider)

    def invalidate(self, provider: Optional[str] = None, key: Optional[str] = None) -> int:
        """Remove cached entries matching `provider` and optional `key`."""
        with self._lock:
            if provider is None:
                removed = len(self._entries)
                self._entries.clear()
                return removed
            ns = str(provider)
            if key is not None:
                cache_key = (ns, str(key))
                if cache_key in self._entries:
                    del self._entries[cache_key]
                    return 1
                return 0
            to_delete = [entry_key for entry_key in self._entries if entry_key[0] == ns]
            for entry_key in to_delete:
                del self._entries[entry_key]
            return len(to_delete)

    def clear(self) -> None:
        """Drop all cached entries while keeping cumulative hit/miss stats."""
        with self._lock:
            self._entries.clear()

    def stats(self) -> Dict[str, Any]:
        """Return a thread-safe snapshot of cache hit/miss counters and size."""
        with self._lock:
            providers = sorted({ns for ns, _ in self._entries})
            return {
                "hits": self._hits,
                "misses": self._misses,
                "errors": self._errors,
                "size": len(self._entries),
                "namespaces": providers,
                "providers": providers,
            }
