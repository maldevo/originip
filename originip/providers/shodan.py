"""Shodan discovery through the public REST API.

The API key is sent as a query parameter, so these requests are marked
non-cacheable and every logged URL is redacted.  A missing key disables the
provider; an invalid key is reported as a provider error.
"""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_API = "https://api.shodan.io/shodan/host/search"


class ShodanProvider(Provider):
    name = "shodan"
    evidence_class = EvidenceClass.SEARCH_ENGINE.value
    description = "Shodan host search (domain, TLS, host, hostname, org and favicon pivots)"
    requires_key = "shodan"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("shodan")
        if not key:
            result.skipped = True
            result.skip_reason = "missing API key 'shodan'"
            return result

        queries = [
            ("domain", f"domain:{context.target}"),
            ("ssl", f'ssl:"{context.target}"'),
            ("ssl_cn", f'ssl.cert.subject.CN:"{context.target}"'),
            ("http_host", f'http.host:"{context.target}"'),
            ("hostname", f'hostname:"{context.target}"'),
            ("org", f'org:"{context.target}"'),
        ]
        for hash_value in context.favicon_hashes[:3]:
            queries.append(("favicon", f"http.favicon.hash:{hash_value}"))

        total_matches = 0
        for label, query in queries:
            response = context.http.get(
                _API,
                params={"key": key, "query": query, "minify": "true"},
                cacheable=False,
                timeout=max(15.0, context.config.timeout),
            )
            if response.error:
                result.errors.append(f"Shodan query {label} failed: {response.error}")
                continue
            if response.status in {401, 403}:
                result.errors.append(
                    f"Shodan rejected the API key (HTTP {response.status}); "
                    "check the key or its plan"
                )
                break
            if response.status == 429:
                result.errors.append("Shodan rate limit reached (HTTP 429)")
                continue
            if response.status != 200:
                result.errors.append(f"Shodan query {label} returned HTTP {response.status}")
                continue
            try:
                payload = response.json()
            except ValueError as exc:
                result.errors.append(f"Shodan query {label} returned malformed JSON: {exc}")
                continue
            if not isinstance(payload, dict):
                result.errors.append(f"Shodan query {label} returned an unexpected JSON type")
                continue
            if payload.get("error"):
                result.errors.append(f"Shodan query {label}: {payload['error']}")
                continue
            matches = payload.get("matches") or []
            if not isinstance(matches, list):
                result.errors.append(f"Shodan query {label}: 'matches' is not a list")
                continue
            total_matches += len(matches)
            for match in matches:
                if not isinstance(match, dict):
                    continue
                ip = normalize_ip(match.get("ip_str") or match.get("ip"))
                if ip is None:
                    continue
                port = match.get("port")
                hostnames = match.get("hostnames") or []
                detail = f"Shodan query '{label}'"
                if port:
                    detail += f" matched port {port}"
                if hostnames:
                    detail += f" (hostnames: {', '.join(str(h) for h in hostnames[:3])})"
                result.add_observation(
                    self.observation(
                        context,
                        ip,
                        detail,
                        reference=f"https://www.shodan.io/host/{ip}",
                    )
                )
                for hostname in hostnames[:5]:
                    try:
                        normalized = normalize_hostname(str(hostname))
                    except ValueError:
                        continue
                    if normalized == context.target or is_subdomain(normalized, context.target):
                        result.add_hostname(normalized, EvidenceClass.SEARCH_ENGINE.value)
        result.metadata["queries"] = len(queries)
        result.metadata["matches"] = total_matches
        return result
