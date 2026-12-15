"""Non-SPF DNS TXT record address discovery.

TXT records occasionally pin a literal address in an ownership token, an ACME
helper record or a legacy ``_origin``/``_direct`` pointer.  This provider
queries the apex and a small set of infrastructure-style names, skips SPF
records (the SPF provider owns those), and records public, non-CDN literals.

It is DNS-only and never contacts the target or a candidate.
"""

from __future__ import annotations

import re

from ..dnsutil import DnsError
from ..models import EvidenceClass, is_global_ip, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

PROBE_NAMES = (
    "",
    "_origin",
    "_direct",
    "_backend",
    "_monitor",
    "_dmarc",
    "_acme-challenge",
    "default._domainkey",
)

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


class TxtLeakProvider(Provider):
    name = "txtleak"
    evidence_class = EvidenceClass.DNS_TXT.value
    description = "Find public IP literals in non-SPF TXT records"
    passive = True

    def unavailable_reason(self, config) -> str | None:
        if not config.txt_leak_discovery:
            return "TXT leak discovery disabled with --no-txtleak"
        return None

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        probes = 0
        accepted = 0
        for label in PROBE_NAMES:
            hostname = context.target if not label else f"{label}.{context.target}"
            try:
                records = context.resolver.resolve(hostname, "TXT")
            except DnsError as exc:
                if exc.kind not in {"nxdomain", "no_answer"}:
                    result.errors.append(f"TXT lookup for {hostname}: {exc}")
                continue
            except Exception as exc:
                result.errors.append(
                    f"TXT lookup for {hostname}: {type(exc).__name__}: {exc}"
                )
                continue
            probes += 1
            for record in records:
                text = str(record)
                if text.strip().lower().startswith("v=spf1"):
                    continue
                for match in _IPV4.finditer(text):
                    ip = normalize_ip(match.group(0))
                    if ip and self._acceptable(context, ip):
                        if result.add_observation(
                            self.observation(
                                context,
                                ip,
                                f"TXT record at {hostname} contains a public address: "
                                f"{' '.join(text.split())[:180]}",
                                reference=hostname,
                            )
                        ):
                            accepted += 1
                for match in _IPV6.finditer(text):
                    value = match.group(0)
                    if value.count(":") < 2:
                        continue
                    ip = normalize_ip(value)
                    if ip and is_global_ip(ip) and self._acceptable(context, ip):
                        if result.add_observation(
                            self.observation(
                                context,
                                ip,
                                f"TXT record at {hostname} contains a public IPv6 address: "
                                f"{' '.join(text.split())[:180]}",
                                reference=hostname,
                            )
                        ):
                            accepted += 1
        result.metadata.update({"probes": probes, "accepted": accepted})
        if not accepted:
            result.warnings.append("no public address found in probed TXT records")
        return result

    @staticmethod
    def _acceptable(context: ProviderContext, ip: str) -> bool:
        if not is_global_ip(ip):
            return False
        if context.cdn_db is not None and context.cdn_db.check_ip(ip) is not None:
            return False
        return True
