"""VirusTotal v2 domain report provider.

The v2 API is still used by the original tool.  It puts the key in the query
string, so requests are not cached and URLs are redacted in errors.
"""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_API = "https://www.virustotal.com/vtapi/v2/domain/report"


class VirusTotalProvider(Provider):
    name = "virustotal"
    evidence_class = EvidenceClass.PASSIVE_DNS.value
    description = "VirusTotal domain report resolutions and subdomains (v2 API)"
    requires_key = "virustotal"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        response = context.http.get(
            _API,
            params={
                "apikey": context.config.api_key("virustotal"),
                "domain": context.target,
            },
            cacheable=False,
            timeout=max(20.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"VirusTotal request failed: {response.error}")
            return result
        if response.status in {204}:
            result.warnings.append("VirusTotal returned no report for this domain")
            return result
        if response.status in {401, 403}:
            result.errors.append(f"VirusTotal rejected the API key (HTTP {response.status})")
            return result
        if response.status != 200:
            result.errors.append(f"VirusTotal returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"VirusTotal returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, dict):
            result.errors.append("VirusTotal returned an unexpected JSON type")
            return result

        resolutions = payload.get("resolutions")
        if resolutions is not None and not isinstance(resolutions, list):
            result.errors.append("VirusTotal 'resolutions' is not a list")
            resolutions = []
        accepted = 0
        for record in resolutions or []:
            if not isinstance(record, dict):
                continue
            ip = normalize_ip(record.get("ip_address"))
            if ip is None:
                continue
            detail = "VirusTotal resolution"
            if record.get("last_resolved"):
                detail += f" (last resolved {record['last_resolved']})"
            if result.add_observation(
                self.observation(
                    context, ip, detail, reference="https://www.virustotal.com/"
                )
            ):
                accepted += 1

        subdomains = payload.get("subdomains")
        if isinstance(subdomains, list):
            for raw_name in subdomains[: context.config.max_hostnames]:
                try:
                    hostname = normalize_hostname(str(raw_name))
                except ValueError:
                    continue
                if hostname == context.target or is_subdomain(hostname, context.target):
                    result.add_hostname(hostname, EvidenceClass.PASSIVE_DNS.value)

        result.metadata["resolutions"] = len(resolutions or [])
        result.metadata["accepted"] = accepted
        result.metadata["subdomains"] = len(subdomains) if isinstance(subdomains, list) else 0
        return result
