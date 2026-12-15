"""Certificate Transparency hostname discovery via Cert Spotter.

Cert Spotter returns certificate issuances, including the DNS names in each
certificate.  Those names are useful for hostname discovery, but a CT record
does not prove which address served the certificate.  The provider therefore
returns hostnames only; the shared resolver later resolves them to addresses.
"""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass
from .base import Provider, ProviderContext, ProviderResult

_API = "https://api.certspotter.com/v1/issuances"


class CertSpotterProvider(Provider):
    name = "certspotter"
    evidence_class = EvidenceClass.CERTIFICATE_TRANSPARENCY.value
    description = "Cert Spotter CT issuances for certificate-derived hostnames (key optional)"
    requires_key = None
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("certspotter")
        headers = {"Accept": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        response = context.http.get(
            _API,
            params={
                "domain": context.target,
                "include_subdomains": "true",
                "expand": "dns_names",
            },
            headers=headers,
            timeout=max(15.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"Cert Spotter request failed: {response.error}")
            return result
        if response.status in {401, 403}:
            result.errors.append(
                f"Cert Spotter rejected the request (HTTP {response.status}); "
                "the optional token may be invalid or rate-limited"
            )
            return result
        if response.status == 429:
            result.errors.append("Cert Spotter rate limit reached (HTTP 429)")
            return result
        if response.status != 200:
            result.errors.append(f"Cert Spotter returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"Cert Spotter returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, list):
            result.errors.append("Cert Spotter returned an unexpected JSON type")
            return result

        names: list[str] = []
        for issuance in payload[:2000]:
            if not isinstance(issuance, dict):
                continue
            raw_names = issuance.get("dns_names")
            if not isinstance(raw_names, list):
                continue
            for raw_name in raw_names:
                try:
                    hostname = normalize_hostname(str(raw_name))
                except ValueError:
                    continue
                if hostname == context.target or is_subdomain(hostname, context.target):
                    if hostname not in names:
                        names.append(hostname)
        for hostname in names[: context.config.max_hostnames]:
            result.add_hostname(hostname, EvidenceClass.CERTIFICATE_TRANSPARENCY.value)
        if len(names) > context.config.max_hostnames:
            result.warnings.append(
                f"certificate hostname limit ({context.config.max_hostnames}) reached"
            )
        result.metadata["issuances"] = len(payload)
        result.metadata["candidate_hostnames"] = len(names)
        if not names:
            result.warnings.append("no certificate-derived hostnames found")
        return result
