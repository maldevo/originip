"""Small TTL cache for provider HTTP responses.

Cache entries are JSON objects keyed by SHA-256 of the cache key.  Callers
must pass a redacted URL as the key; credentials in query strings are never
written to disk.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable


class ResponseCache:
    def __init__(
        self,
        directory: str | Path,
        ttl: int = 3600,
        *,
        clock: Callable[[], float] = time.time,
        enabled: bool = True,
    ):
        self.directory = Path(directory).expanduser()
        self.ttl = max(0, int(ttl))
        self._clock = clock
        self.enabled = enabled and self.ttl > 0
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.writes = 0

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / f"{digest}.json"

    def get(self, key: str) -> dict[str, Any] | None:
        if not self.enabled:
            return None
        path = self._path(key)
        try:
            with self._lock:
                if not path.exists():
                    self.misses += 1
                    return None
                data = json.loads(path.read_text(encoding="utf-8"))
            if int(data.get("expires_at", 0)) <= int(self._clock()):
                self.misses += 1
                return None
            self.hits += 1
            return data
        except (OSError, ValueError, TypeError):
            self.misses += 1
            return None

    def set(self, key: str, value: dict[str, Any]) -> None:
        if not self.enabled:
            return
        path = self._path(key)
        payload = {
            "key": key,
            "fetched_at": int(self._clock()),
            "expires_at": int(self._clock()) + self.ttl,
            "value": value,
        }
        try:
            with self._lock:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd, temporary = tempfile.mkstemp(
                    dir=str(path.parent), prefix=".tmp-", suffix=".json"
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump(payload, handle, ensure_ascii=False)
                    os.replace(temporary, path)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
            self.writes += 1
        except OSError:
            # Caching is best-effort and must never fail a run.
            return

    def clear(self) -> int:
        if not self.directory.exists():
            return 0
        removed = 0
        for path in self.directory.glob("*.json"):
            try:
                path.unlink()
                removed += 1
            except OSError:
                continue
        return removed

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "directory": str(self.directory),
            "ttl_seconds": self.ttl,
            "hits": self.hits,
            "misses": self.misses,
            "writes": self.writes,
        }
