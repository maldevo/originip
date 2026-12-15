"""AlienVault OTX passive DNS provider (optional API key)."""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_BASE = "https://otx.alienvault.com/api/v1/indicators"


class AlienVaultProvider(Provider):
    name = "alienvault"
    evidence_class = EvidenceClass.PASSIVE_DNS.value
    description = "AlienVault OTX passive DNS (API key optional; higher limits with a key)"
    requires_key = None
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("alienvault")
        indicator_type = "hostname" if context.target.count(".") > 1 else "domain"
        url = f"{_BASE}/{indicator_type}/{context.target}/passive_dns"
        headers = {"X-OTX-API-KEY": key} if key else {}
        response = context.http.get(
            url,
            headers=headers,
            timeout=max(20.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"AlienVault OTX request failed: {response.error}")
            return result
        if response.status in {401, 403}:
            result.errors.append(
                f"AlienVault OTX returned HTTP {response.status}; provide a key with --config or use fewer requests"
            )
            return result
        if response.status == 429:
            result.errors.append("AlienVault OTX rate limit reached (HTTP 429)")
            return result
        if response.status != 200:
            result.errors.append(f"AlienVault OTX returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"AlienVault OTX returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, dict):
            result.errors.append("AlienVault OTX returned an unexpected JSON type")
            return result
        records = payload.get("passive_dns")
        if records is None:
            result.warnings.append("AlienVault OTX returned no passive_dns field")
            records = []
        if not isinstance(records, list):
            result.errors.append("AlienVault OTX passive_dns is not a list")
            return result

        accepted = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            ip = normalize_ip(record.get("address"))
            if ip is None:
                continue
            record_type = str(record.get("record_type", "A"))
            if record_type not in {"A", "AAAA"}:
                continue
            hostname = str(record.get("hostname", "")).strip()
            detail = f"OTX passive DNS ({record_type})"
            if hostname:
                detail += f" for {hostname[:160]}"
                try:
                    normalized = normalize_hostname(hostname)
                except ValueError:
                    normalized = ""
                if normalized and (
                    normalized == context.target or is_subdomain(normalized, context.target)
                ):
                    result.add_hostname(normalized, EvidenceClass.PASSIVE_DNS.value)
            first = record.get("first", "")
            last = record.get("last", "")
            if first or last:
                detail += f" ({first}..{last})"
            if result.add_observation(
                self.observation(
                    context,
                    ip,
                    detail,
                    reference="https://otx.alienvault.com/",
                )
            ):
                accepted += 1
        result.metadata["records"] = len(records)
        result.metadata["accepted"] = accepted
        result.metadata["authenticated"] = bool(key)
        return result
