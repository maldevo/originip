"""Split-DNS / partial-proxy detection.

Many organizations put only ``www`` behind a CDN while leaving the apex or a
mail/admin sibling in DNS-only mode.  When a CDN-fronted front door exists and
a sibling resolves to a public address outside known CDN ranges, that address
is a candidate worth reviewing.

The provider is DNS-only.  It does not connect to the target or to any
candidate.  It reuses the shared resolver and CDN database.
"""

from __future__ import annotations

from ..dnsutil import resolve_hostname
from ..models import EvidenceClass, is_global_ip
from .base import Provider, ProviderContext, ProviderResult

PROBE_LABELS = (
    "mail",
    "smtp",
    "ftp",
    "direct",
    "origin",
    "backend",
    "cpanel",
    "webmail",
)


class SplitDnsProvider(Provider):
    name = "splitdns"
    evidence_class = EvidenceClass.SPLIT_DNS.value
    description = "Detect a non-CDN apex/mail/admin sibling next to a CDN-fronted www host"
    passive = True

    def unavailable_reason(self, config) -> str | None:
        if not config.split_dns_discovery:
            return "split-DNS discovery disabled with --no-splitdns"
        return None

    def _resolve(self, context: ProviderContext, hostname: str) -> list[str]:
        resolution = resolve_hostname(
            context.resolver,
            hostname,
            include_ipv6=True,
            max_addresses=8,
        )
        return resolution.addresses

    def _is_cdn(self, context: ProviderContext, ip: str) -> bool:
        if context.cdn_db is None:
            return False
        assessment = context.cdn_db.check_ip(ip)
        return assessment is not None

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        apex_addresses = self._resolve(context, context.target)
        www_host = f"www.{context.target}"
        www_addresses = self._resolve(context, www_host)

        apex_fronted = bool(apex_addresses) and all(
            self._is_cdn(context, ip) for ip in apex_addresses
        )
        www_fronted = bool(www_addresses) and all(
            self._is_cdn(context, ip) for ip in www_addresses
        )
        if not apex_fronted and not www_fronted:
            result.warnings.append(
                "no CDN-fronted apex or www address was identified; split-DNS signal is not applicable"
            )
            result.metadata.update(
                {
                    "apex_addresses": apex_addresses,
                    "www_addresses": www_addresses,
                    "front_door": "",
                }
            )
            return result

        front_name = www_host if www_fronted else context.target
        result.metadata["front_door"] = front_name
        seen: set[str] = set()
        accepted = 0

        def add(ip: str, hostname: str) -> None:
            nonlocal accepted
            if ip in seen or not is_global_ip(ip) or self._is_cdn(context, ip):
                return
            seen.add(ip)
            if result.add_observation(
                self.observation(
                    context,
                    ip,
                    f"split-DNS: {hostname} resolves to non-CDN {ip} while "
                    f"{front_name} is CDN-fronted",
                    reference=hostname,
                )
            ):
                accepted += 1

        # The classic case: www is fronted and the apex points directly at the
        # origin.  Only consider the apex when it is not itself the front door.
        if front_name == www_host:
            for ip in apex_addresses:
                add(ip, context.target)

        probed: list[str] = []
        for label in PROBE_LABELS:
            hostname = f"{label}.{context.target}"
            if hostname == front_name:
                continue
            probed.append(hostname)
            for ip in self._resolve(context, hostname):
                add(ip, hostname)

        result.metadata.update(
            {
                "apex_addresses": apex_addresses,
                "www_addresses": www_addresses,
                "probed_hostnames": probed,
                "accepted": accepted,
            }
        )
        if not accepted:
            result.warnings.append("no non-CDN sibling address was found")
        return result
