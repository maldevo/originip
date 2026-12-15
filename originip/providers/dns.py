"""Current DNS discovery (A, AAAA, CNAME)."""

from __future__ import annotations

from ..dnsutil import resolve_hostname
from ..models import EvidenceClass
from .base import Provider, ProviderContext, ProviderResult


class DnsProvider(Provider):
    name = "dns"
    evidence_class = EvidenceClass.DNS_CURRENT.value
    description = "Authoritative-style recursive lookup of A, AAAA and CNAME records for the target"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        resolution = resolve_hostname(
            context.resolver,
            context.target,
            include_ipv6=True,
            max_addresses=context.config.max_candidates,
        )
        result.errors.extend(resolution.errors)
        if not resolution.addresses and not resolution.cnames:
            result.errors.append(f"no A/AAAA/CNAME records returned for {context.target}")
        for ip in resolution.addresses:
            result.add_observation(
                self.observation(
                    context,
                    ip,
                    f"current DNS resolution of {context.target}",
                    reference=context.target,
                )
            )
        for cname in resolution.cnames:
            result.add_hostname(cname, EvidenceClass.DNS_CURRENT.value)
        result.metadata["addresses"] = resolution.addresses
        result.metadata["cnames"] = resolution.cnames
        return result
