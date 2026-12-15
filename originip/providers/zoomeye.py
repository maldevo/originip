"""ZoomEye domain host inventory.

ZoomEye's domain search returns hosts it has crawled under the target and the
addresses it resolved for them.  It is an asset inventory with a distinctly
APAC-weighted scan corpus, not a certificate-fingerprint pivot.
"""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass, Observation, is_global_ip, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_API = "https://api.zoomeye.org/domain/search"


class ZoomEyeProvider(Provider):
    name = "zoomeye"
    evidence_class = EvidenceClass.ASSET_INVENTORY.value
    description = "ZoomEye domain host inventory (requires API key)"
    requires_key = "zoomeye"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("zoomeye")
        response = context.http.get(
            _API,
            params={"q": f"domain:{context.target}", "type": 1, "page": 1},
            headers={"API-KEY": key, "Accept": "application/json"},
            timeout=max(20.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"ZoomEye request failed: {response.error}")
            return result
        if response.status in {401, 403}:
            result.errors.append(
                f"ZoomEye rejected the API key or plan (HTTP {response.status})"
            )
            return result
        if response.status == 429:
            result.errors.append("ZoomEye rate limit reached (HTTP 429)")
            return result
        if response.status != 200:
            result.errors.append(f"ZoomEye returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"ZoomEye returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, dict):
            result.errors.append("ZoomEye returned an unexpected JSON type")
            return result
        hosts = payload.get("list")
        if hosts is None:
            result.warnings.append("ZoomEye response has no 'list' field")
            hosts = []
        if not isinstance(hosts, list):
            result.errors.append("ZoomEye 'list' is not a list")
            return result

        accepted = 0
        unresolved = 0
        for host in hosts[: context.config.max_hostnames]:
            if not isinstance(host, dict):
                continue
            hostname = ""
            try:
                hostname = normalize_hostname(str(host.get("name", "")))
            except ValueError:
                hostname = ""
            target = context.target
            if hostname:
                if hostname != context.target and not is_subdomain(hostname, context.target):
                    # Domain search can return shared-hosting noise; never
                    # attach an unrelated host to the target.
                    continue
                target = hostname

            raw_ips = host.get("ip")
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
                    detail=f"ZoomEye inventory host {hostname or context.target} at {ip}",
                    reference="https://www.zoomeye.org/",
                )
                if result.add_observation(observation):
                    accepted += 1
            if not found and target != context.target:
                if result.add_hostname(target, EvidenceClass.ASSET_INVENTORY.value):
                    unresolved += 1
        result.metadata.update(
            {"hosts": len(hosts), "accepted": accepted, "hostnames_without_address": unresolved}
        )
        if not accepted and not unresolved:
            result.warnings.append("ZoomEye returned no usable hosts")
        return result
