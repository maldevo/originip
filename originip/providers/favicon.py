"""Favicon hash discovery.

The favicon is fetched from the target's own public hostname (never from a
candidate IP).  Passive mode skips this provider because it performs an HTTP
request; a fully passive run therefore makes no target or candidate HTTP
connections.
"""

from __future__ import annotations

from ..dnsutil import DnsError
from ..favicon import fetch_favicons
from .base import Provider, ProviderContext, ProviderResult


class FaviconProvider(Provider):
    name = "favicon"
    evidence_class = "favicon"
    description = "Fetch the target favicon and compute Shodan-compatible hashes for scan-engine pivoting"
    passive = False

    def unavailable_reason(self, config) -> str | None:
        if config.passive:
            return "passive mode disables target HTTP requests"
        if not config.favicon:
            return "favicon discovery disabled with --no-favicon"
        return None

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        favicons = fetch_favicons(context.http, context.target, timeout=context.config.timeout)
        result.errors.extend(favicons.errors)
        result.metadata["hashes"] = list(favicons.hashes)
        result.metadata["urls"] = list(favicons.urls)
        if not favicons.hashes:
            result.warnings.append("no favicon could be retrieved or hashed")
        # Feed the hashes into Shodan (and any future scan-engine provider)
        # without creating a consensus dependency between providers.
        context.favicon_hashes[:] = list(favicons.hashes)
        return result
