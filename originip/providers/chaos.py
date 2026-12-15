"""ProjectDiscovery Chaos subdomain inventory.

Chaos returns subdomain labels, not addresses.  The provider records them as
asset-inventory hostnames and lets the shared engine resolve them once.  This
avoids a second DNS pipeline and keeps candidate creation in one place.
"""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass
from .base import Provider, ProviderContext, ProviderResult

_API = "https://dns.projectdiscovery.io/dns/{target}/subdomains"


class ChaosProvider(Provider):
    name = "chaos"
    evidence_class = EvidenceClass.ASSET_INVENTORY.value
    description = "ProjectDiscovery Chaos subdomain inventory (requires PDCP API key)"
    requires_key = "chaos"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("chaos")
        response = context.http.get(
            _API.format(target=context.target),
            headers={"Authorization": key, "Accept": "application/json"},
            timeout=max(20.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"Chaos request failed: {response.error}")
            return result
        if response.status in {401, 403}:
            result.errors.append(
                f"Chaos rejected the API key or plan (HTTP {response.status})"
            )
            return result
        if response.status == 429:
            result.errors.append("Chaos rate limit reached (HTTP 429)")
            return result
        if response.status == 404:
            result.warnings.append("Chaos has no dataset for this domain")
            return result
        if response.status != 200:
            result.errors.append(f"Chaos returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"Chaos returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, dict):
            result.errors.append("Chaos returned an unexpected JSON type")
            return result
        labels = payload.get("subdomains")
        if labels is None:
            result.warnings.append("Chaos response has no 'subdomains' field")
            labels = []
        if not isinstance(labels, list):
            result.errors.append("Chaos 'subdomains' is not a list")
            return result

        accepted = 0
        for raw in labels[: context.config.max_hostnames]:
            text = str(raw).strip()
            if not text:
                continue
            hostname_text = text if "." in text else f"{text}.{context.target}"
            try:
                hostname = normalize_hostname(hostname_text)
            except ValueError:
                continue
            if hostname == context.target or is_subdomain(hostname, context.target):
                if result.add_hostname(hostname, EvidenceClass.ASSET_INVENTORY.value):
                    accepted += 1
        result.metadata.update({"labels": len(labels), "accepted": accepted})
        if not accepted:
            result.warnings.append("Chaos returned no usable subdomains")
        return result
