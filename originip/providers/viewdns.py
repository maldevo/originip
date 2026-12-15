"""ViewDNS historical IP provider."""

from __future__ import annotations

from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult


class ViewDnsProvider(Provider):
    name = "viewdns"
    evidence_class = EvidenceClass.PASSIVE_DNS.value
    description = "ViewDNS.info IP history (historical DNS)"
    requires_key = "viewdns"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("viewdns")
        response = context.http.get(
            "https://api.viewdns.info/iphistory/",
            params={"domain": context.target, "apikey": key, "output": "json"},
            cacheable=False,  # API key is in the query string
            timeout=max(15.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"ViewDNS request failed: {response.error}")
            return result
        if response.status in {401, 403}:
            result.errors.append(f"ViewDNS rejected the API key (HTTP {response.status})")
            return result
        if response.status != 200:
            result.errors.append(f"ViewDNS returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"ViewDNS returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, dict):
            result.errors.append("ViewDNS returned an unexpected JSON type")
            return result
        body = payload.get("response")
        if not isinstance(body, dict):
            result.errors.append("ViewDNS response is missing the 'response' object")
            return result
        records = body.get("records")
        if not isinstance(records, list):
            result.errors.append("ViewDNS response is missing the 'records' list")
            return result
        count = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            ip = normalize_ip(record.get("ip"))
            if ip is None:
                continue
            detail = "ViewDNS historical IP"
            if record.get("lastseen"):
                detail += f" (last seen {record['lastseen']})"
            if result.add_observation(
                self.observation(context, ip, detail, reference="https://viewdns.info/iphistory/")
            ):
                count += 1
        result.metadata["records"] = len(records)
        result.metadata["accepted"] = count
        return result
