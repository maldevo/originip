"""HTTP client with timeouts, retries, backoff, rate limiting and caching.

Providers use this instead of calling ``requests`` directly so that failure
modes are uniform and testable.  The client never raises for network or HTTP
errors; callers inspect ``HttpResponse.error`` and ``status``.
"""

from __future__ import annotations

import json as jsonlib
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from .cache import ResponseCache
from .rate_limit import HostRateLimiter

USER_AGENT = (
    "OriginIP/2.0 (security research; authorized use only; "
    "+https://github.com/maldevo/originip)"
)

RETRY_STATUSES = {408, 425, 429, 500, 502, 503, 504}
_SECRET_PARAM_HINTS = {
    "key",
    "apikey",
    "api_key",
    "token",
    "access_token",
    "x-apikey",
}


def redact_url(url: str) -> str:
    """Replace credential-looking query values and userinfo with ``REDACTED``."""

    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid-url>"
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "REDACTED@" + netloc.rsplit("@", 1)[1]
    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in _SECRET_PARAM_HINTS or "key" in key.lower() or "token" in key.lower():
            query.append((key, "REDACTED"))
        else:
            query.append((key, value))
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), parts.fragment))


@dataclass
class HttpResponse:
    url: str
    status: int = 0
    text: str = ""
    content: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    from_cache: bool = False
    elapsed_ms: int = 0
    error: str = ""
    attempts: int = 0

    @property
    def ok(self) -> bool:
        return self.error == "" and 200 <= self.status < 400

    def json(self) -> Any:
        if not self.text:
            raise ValueError("empty response body")
        return jsonlib.loads(self.text)

    def to_cache_dict(self) -> dict[str, Any]:
        import base64

        return {
            "url": redact_url(self.url),
            "status": self.status,
            "text": self.text,
            "content_b64": base64.b64encode(self.content).decode("ascii"),
            "headers": self.headers,
        }

    @classmethod
    def from_cache_dict(cls, data: dict[str, Any], url: str) -> "HttpResponse":
        import base64

        value = data.get("value", data)
        try:
            content = base64.b64decode(value.get("content_b64") or "")
        except (ValueError, TypeError):
            content = b""
        return cls(
            url=url,
            status=int(value.get("status", 0)),
            text=str(value.get("text", "")),
            content=content,
            headers={str(k).lower(): str(v) for k, v in (value.get("headers") or {}).items()},
            from_cache=True,
        )


class HttpClient:
    def __init__(
        self,
        *,
        timeout: float = 10.0,
        retries: int = 2,
        backoff: float = 0.5,
        max_backoff: float = 8.0,
        rate_limit: float = 0.0,
        cache: ResponseCache | None = None,
        session: requests.Session | None = None,
        user_agent: str = USER_AGENT,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = random.random,
    ):
        self.timeout = max(0.5, float(timeout))
        self.retries = max(0, int(retries))
        self.backoff = max(0.0, float(backoff))
        self.max_backoff = max(self.backoff, float(max_backoff))
        self.limiter = HostRateLimiter(rate_limit)
        self.cache = cache
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", user_agent)
        self._sleep = sleep
        self._jitter = jitter
        self.requests_made = 0

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:
            pass

    def _cache_key(self, method: str, url: str, params: dict[str, Any] | None, headers: dict[str, str] | None) -> str:
        items = sorted((params or {}).items(), key=lambda item: str(item[0]))
        header_names = sorted((headers or {}).keys())
        return f"{method}|{redact_url(url)}|{urlencode(items)}|{','.join(header_names)}"

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        allow_redirects: bool = True,
        cacheable: bool = True,
    ) -> HttpResponse:
        method = "GET"
        cache_key = self._cache_key(method, url, params, headers)
        if cacheable and self.cache is not None:
            cached = self.cache.get(cache_key)
            if cached is not None:
                return HttpResponse.from_cache_dict(cached, redact_url(url))

        effective_timeout = max(0.5, float(timeout or self.timeout))
        last_error = ""
        last_status = 0
        last_text = ""
        last_content = b""
        last_headers: dict[str, str] = {}
        attempts = 0

        for attempt in range(self.retries + 1):
            attempts = attempt + 1
            host = urlsplit(url).hostname or ""
            self.limiter.acquire(host)
            started = time.monotonic()
            try:
                self.requests_made += 1
                response = self.session.get(
                    url,
                    headers=headers,
                    params=params,
                    timeout=effective_timeout,
                    allow_redirects=allow_redirects,
                )
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                last_status = 0
            except Exception as exc:  # defensive: session adapters can raise anything
                last_error = f"{type(exc).__name__}: {exc}"
                last_status = 0
            else:
                elapsed_ms = int((time.monotonic() - started) * 1000)
                last_status = int(getattr(response, "status_code", 0) or 0)
                last_text = getattr(response, "text", "") or ""
                raw_content = getattr(response, "content", b"") or b""
                last_content = (
                    bytes(raw_content)
                    if isinstance(raw_content, (bytes, bytearray))
                    else str(raw_content).encode("utf-8", "replace")
                )
                raw_headers = getattr(response, "headers", {}) or {}
                last_headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
                last_error = ""
                if last_status not in RETRY_STATUSES:
                    result = HttpResponse(
                        url=redact_url(str(getattr(response, "url", url))),
                        status=last_status,
                        text=last_text,
                        content=last_content,
                        headers=last_headers,
                        elapsed_ms=elapsed_ms,
                        attempts=attempts,
                    )
                    self._store(cacheable, cache_key, result)
                    return result
                last_error = f"HTTP {last_status}"
                # Honor Retry-After for 429/503 when present.
                retry_after = last_headers.get("retry-after", "")
                if retry_after.isdigit() and attempt < self.retries:
                    delay = min(float(retry_after), self.max_backoff)
                    self._sleep(delay)
                    continue
            if attempt < self.retries:
                delay = min(
                    self.max_backoff,
                    self.backoff * (2 ** attempt) + self._jitter() * self.backoff,
                )
                if delay > 0:
                    self._sleep(delay)

        result = HttpResponse(
            url=redact_url(url),
            status=last_status,
            text=last_text,
            content=last_content,
            headers=last_headers,
            error=last_error,
            attempts=attempts,
        )
        return result

    def _store(self, cacheable: bool, cache_key: str, response: HttpResponse) -> None:
        if not cacheable or self.cache is None or response.status != 200:
            return
        self.cache.set(cache_key, response.to_cache_dict())
