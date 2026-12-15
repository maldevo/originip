"""Favicon hashing and retrieval.

``mmh3`` is a small dependency but it is a compiled extension that is often
missing on research laptops.  A pure-Python MurmurHash3 x86_32 implementation
is included so favicon discovery works without it; behaviour matches
``mmh3.hash`` for the 32-bit signed return value.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from urllib.parse import urljoin

from .http import HttpClient

_MASK = 0xFFFFFFFF
_ICON_PATTERN = re.compile(
    r"""<link[^>]+rel=["']?(?:shortcut\s+icon|icon|apple-touch-icon)["']?[^>]*href=["']?([^"'>\s]+)""",
    re.IGNORECASE,
)
_MAX_FAVICON_BYTES = 512 * 1024


def _rotl32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & _MASK


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32, matching ``mmh3.hash`` (signed 32-bit)."""

    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & _MASK
    nblocks = length // 4

    for index in range(nblocks):
        offset = index * 4
        k1 = int.from_bytes(data[offset : offset + 4], "little")
        k1 = (k1 * c1) & _MASK
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & _MASK
        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & _MASK

    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & _MASK
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & _MASK
        h1 ^= k1

    h1 ^= length
    # fmix32
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & _MASK
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & _MASK
    h1 ^= h1 >> 16

    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def favicon_hash(content: bytes) -> int:
    """Shodan-compatible favicon hash (base64 of raw bytes, then mmh3)."""

    return murmur3_32(base64.encodebytes(content))


@dataclass
class FaviconResult:
    hashes: list[int]
    urls: list[str]
    errors: list[str]

    def to_dict(self) -> dict:
        return {"hashes": list(self.hashes), "urls": list(self.urls), "errors": list(self.errors)}


def _extract_icons(html: str, base_url: str) -> list[str]:
    urls = []
    for match in _ICON_PATTERN.finditer(html or ""):
        href = match.group(1).strip()
        if href.startswith("//"):
            href = "https:" + href
        elif href.startswith(("http://", "https://")):
            pass
        else:
            href = urljoin(base_url, href)
        if href not in urls:
            urls.append(href)
    return urls


def fetch_favicons(
    http: HttpClient,
    hostname: str,
    *,
    max_icons: int = 5,
    timeout: float | None = None,
) -> FaviconResult:
    """Retrieve favicon candidates for a target host.

    This contacts the target itself (not candidate addresses).  It is skipped
    by callers in passive-only mode when ``--no-target-http`` semantics are
    required; the default passive mode still allows reading the target's own
    public content because no candidate addresses are touched.
    """

    result = FaviconResult(hashes=[], urls=[], errors=[])
    hashes: list[int] = []
    sources: list[str] = []

    def add(content: bytes, url: str) -> None:
        if not content or len(content) > _MAX_FAVICON_BYTES:
            return
        digest = favicon_hash(content)
        if digest not in hashes:
            hashes.append(digest)
            sources.append(url)

    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}/favicon.ico"
        response = http.get(url, timeout=timeout, allow_redirects=True)
        if response.error:
            result.errors.append(f"{url}: {response.error}")
            continue
        if response.status == 200 and response.text:
            # ``requests`` decodes text; favicons are binary, so re-encode the
            # text using its original bytes where possible.
            content = _response_bytes(response)
            add(content, url)
            if hashes:
                return FaviconResult(hashes, sources, result.errors)

    page_url = f"https://{hostname}/"
    page = http.get(page_url, timeout=timeout, allow_redirects=True)
    if page.error:
        result.errors.append(f"{page_url}: {page.error}")
        return FaviconResult(hashes, sources, result.errors)
    if not page.text:
        result.errors.append(f"{page_url}: empty body")
        return FaviconResult(hashes, sources, result.errors)

    for icon_url in _extract_icons(page.text, page_url)[:max_icons]:
        response = http.get(icon_url, timeout=timeout, allow_redirects=True)
        if response.error or response.status != 200:
            continue
        add(_response_bytes(response), icon_url)
    return FaviconResult(hashes, sources, result.errors)


def _response_bytes(response) -> bytes:
    """Best-effort raw bytes for a response produced by the HTTP client."""

    raw = getattr(response, "content", None)
    if isinstance(raw, (bytes, bytearray)) and raw:
        return bytes(raw)
    try:
        return response.text.encode("utf-8", "surrogateescape")
    except Exception:
        return b""
