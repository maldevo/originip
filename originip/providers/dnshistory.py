"""DNSHistory.org HTML scrape provider.

This is a best-effort scraper.  The page embeds addresses of unrelated
services, so results carry the historical-DNS class only and include a
warning.  Failures are recorded, never ignored.
"""

from __future__ import annotations

import re

from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = "https://dnshistory.org/historical-dns-records/a/{target}"


class DnsHistoryProvider(Provider):
    name = "dnshistory"
    evidence_class = EvidenceClass.DNS_HISTORICAL.value
    description = "DNSHistory.org historical A records (HTML scrape)"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        response = context.http.get(
            _URL.format(target=context.target),
            timeout=max(20.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"DNSHistory request failed: {response.error}")
            return result
        if response.status != 200:
            result.errors.append(f"DNSHistory returned HTTP {response.status}")
            return result
        if not response.text:
            result.warnings.append("DNSHistory returned an empty page")
            return result

        found = 0
        for raw_ip in _IPV4.findall(response.text[:2_000_000]):
            ip = normalize_ip(raw_ip)
            if ip is None:
                continue
            if result.add_observation(
                self.observation(
                    context,
                    ip,
                    "DNSHistory historical A record (scraped; unrelated addresses may be present)",
                    reference=_URL.format(target=context.target),
                )
            ):
                found += 1
        result.metadata["addresses"] = found
        if not found:
            result.warnings.append("DNSHistory page contained no usable IP addresses")
        return result
