"""SecurityTrails historical DNS and subdomain provider."""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_BASE = "https://api.securitytrails.com/v1"


class SecurityTrailsProvider(Provider):
    name = "securitytrails"
    evidence_class = EvidenceClass.DNS_HISTORICAL.value
    description = "SecurityTrails historical A records and subdomains"
    requires_key = "securitytrails"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("securitytrails")
        headers = {"APIKEY": key, "Accept": "application/json"}

        history = context.http.get(
            f"{_BASE}/history/{context.target}/dns/a",
            headers=headers,
            timeout=max(15.0, context.config.timeout),
        )
        if history.error:
            result.errors.append(f"SecurityTrails A history failed: {history.error}")
        elif history.status in {401, 403}:
            result.errors.append(f"SecurityTrails rejected the API key (HTTP {history.status})")
        elif history.status != 200:
            result.errors.append(f"SecurityTrails A history returned HTTP {history.status}")
        else:
            self._parse_history(context, history, result)

        subdomains = context.http.get(
            f"{_BASE}/domain/{context.target}/subdomains",
            headers=headers,
            params={"children_only": "false"},
            timeout=max(15.0, context.config.timeout),
        )
        if subdomains.status == 200:
            self._parse_subdomains(context, subdomains, result)
        elif subdomains.status in {401, 403}:
            result.warnings.append(
                f"SecurityTrails subdomain endpoint unavailable (HTTP {subdomains.status})"
            )
        elif not subdomains.error and subdomains.status != 404:
            result.warnings.append(
                f"SecurityTrails subdomain endpoint returned HTTP {subdomains.status}"
            )
        return result

    def _parse_history(self, context: ProviderContext, response, result: ProviderResult) -> None:
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"SecurityTrails A history returned malformed JSON: {exc}")
            return
        if not isinstance(payload, dict):
            result.errors.append("SecurityTrails A history returned an unexpected JSON type")
            return
        records = payload.get("records")
        if not isinstance(records, list):
            result.errors.append("SecurityTrails A history is missing the 'records' list")
            return
        accepted = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            first_seen = record.get("first_seen", "")
            last_seen = record.get("last_seen", "")
            values = record.get("values")
            if not isinstance(values, list):
                continue
            for value in values:
                if not isinstance(value, dict):
                    continue
                ip = normalize_ip(value.get("ip"))
                if ip is None:
                    # Regression: the baseline added None for malformed rows.
                    continue
                detail = "SecurityTrails historical A record"
                if first_seen or last_seen:
                    detail += f" ({first_seen}..{last_seen})"
                if result.add_observation(
                    self.observation(
                        context, ip, detail, reference="https://securitytrails.com/"
                    )
                ):
                    accepted += 1
        result.metadata["history_records"] = len(records)
        result.metadata["history_ips"] = accepted

    def _parse_subdomains(self, context: ProviderContext, response, result: ProviderResult) -> None:
        try:
            payload = response.json()
        except ValueError as exc:
            result.warnings.append(f"SecurityTrails subdomains returned malformed JSON: {exc}")
            return
        if not isinstance(payload, dict):
            result.warnings.append("SecurityTrails subdomains returned an unexpected JSON type")
            return
        names = payload.get("subdomains")
        if not isinstance(names, list):
            result.warnings.append("SecurityTrails subdomains response has no 'subdomains' list")
            return
        accepted = 0
        for raw_name in names[: context.config.max_hostnames]:
            candidate = str(raw_name).strip()
            if "." not in candidate:
                candidate = f"{candidate}.{context.target}"
            try:
                hostname = normalize_hostname(candidate)
            except ValueError:
                continue
            if hostname == context.target or is_subdomain(hostname, context.target):
                if result.add_hostname(hostname, EvidenceClass.DNS_HISTORICAL.value):
                    accepted += 1
        result.metadata["subdomains"] = accepted
