"""FullHunt attack-surface host inventory.

FullHunt maps a domain to hosts it has crawled and the addresses it observed.
It is an asset inventory, not a certificate-fingerprint pivot: an origin that
never reused the front-door certificate can still appear here.
"""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass, Observation, is_global_ip, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_API = "https://fullhunt.io/api/v1/domain/{target}/details"


class FullHuntProvider(Provider):
    name = "fullhunt"
    evidence_class = EvidenceClass.ASSET_INVENTORY.value
    description = "FullHunt domain host inventory (requires API key)"
    requires_key = "fullhunt"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("fullhunt")
        response = context.http.get(
            _API.format(target=context.target),
            headers={"X-API-KEY": key, "Accept": "application/json"},
            timeout=max(20.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"FullHunt request failed: {response.error}")
            return result
        if response.status in {401, 403}:
            result.errors.append(
                f"FullHunt rejected the API key or plan (HTTP {response.status})"
            )
            return result
        if response.status == 429:
            result.errors.append("FullHunt rate limit reached (HTTP 429)")
            return result
        if response.status == 404:
            result.warnings.append("FullHunt has no details for this domain")
            return result
        if response.status != 200:
            result.errors.append(f"FullHunt returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"FullHunt returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, dict):
            result.errors.append("FullHunt returned an unexpected JSON type")
            return result
        hosts = payload.get("hosts")
        if hosts is None:
            result.warnings.append("FullHunt response has no 'hosts' field")
            hosts = []
        if not isinstance(hosts, list):
            result.errors.append("FullHunt 'hosts' is not a list")
            return result

        accepted = 0
        unresolved_hostnames = 0
        for host in hosts[: context.config.max_hostnames]:
            if not isinstance(host, dict):
                continue
            hostname = ""
            try:
                hostname = normalize_hostname(str(host.get("host", "")))
            except ValueError:
                hostname = ""
            target = context.target
            if hostname:
                if hostname != context.target and not is_subdomain(hostname, context.target):
                    # FullHunt is a domain inventory; ignore unrelated hostnames
                    # defensively in case the API returns shared-hosting noise.
                    continue
                target = hostname

            raw_ips = host.get("ip_address")
            values = raw_ips if isinstance(raw_ips, list) else [raw_ips]
            found = False
            for value in values:
                ip = normalize_ip(value)
                if ip is None or not is_global_ip(ip):
                    continue
                found = True
                observation = Observation(
                    ip=ip,
                    evidence_class=EvidenceClass.ASSET_INVENTORY.value,
                    source=self.name,
                    target=target,
                    detail=f"FullHunt observed host {hostname or context.target} at {ip}",
                    reference="https://fullhunt.io/",
                )
                if result.add_observation(observation):
                    accepted += 1
            if not found and target != context.target:
                if result.add_hostname(target, EvidenceClass.ASSET_INVENTORY.value):
                    unresolved_hostnames += 1
        result.metadata.update(
            {
                "hosts": len(hosts),
                "accepted": accepted,
                "hostnames_without_address": unresolved_hostnames,
            }
        )
        if not accepted and not unresolved_hostnames:
            result.warnings.append("FullHunt returned no usable hosts")
        return result
