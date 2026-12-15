"""Wordlist-based discovery of likely origin hostnames.

The provider resolves a small, curated set of common labels such as
``origin``, ``direct`` and ``backend`` under the target.  It is purely a DNS
dictionary lookup: it does not crawl, send HTTP requests or contact any
candidate.  A hit is a hypothesis about naming, not proof of an origin.
"""

from __future__ import annotations

from pathlib import Path

from ..dnsutil import resolve_hostname
from ..models import EvidenceClass, is_global_ip
from .base import Provider, ProviderContext, ProviderResult

DEFAULT_LABELS = (
    "origin",
    "direct",
    "backend",
    "api",
    "staging",
    "stage",
    "dev",
    "develop",
    "test",
    "testing",
    "prod",
    "production",
    "app",
    "portal",
    "admin",
    "internal",
    "intranet",
    "vpn",
    "mail",
    "smtp",
    "webmail",
    "cpanel",
    "ftp",
    "dashboard",
    "status",
    "monitor",
    "assets",
    "static",
    "media",
    "files",
    "download",
    "oldsite",
    "legacy",
    "beta",
    "demo",
)


class SubdomainProvider(Provider):
    name = "subdomain"
    evidence_class = EvidenceClass.DNS_CURRENT.value
    description = "Resolve a curated wordlist of likely origin/direct/backend hostnames"
    passive = True

    def unavailable_reason(self, config) -> str | None:
        if not config.subdomain_discovery:
            return "subdomain discovery disabled with --no-subdomains"
        return None

    def labels(self, config) -> list[str]:
        labels = list(DEFAULT_LABELS)
        if config.subdomain_wordlist:
            try:
                extra = [
                    line.strip().lower()
                    for line in Path(config.subdomain_wordlist)
                    .expanduser()
                    .read_text(encoding="utf-8")
                    .splitlines()
                ]
            except OSError:
                extra = []
            for label in extra:
                if not label or label.startswith("#"):
                    continue
                if label not in labels:
                    labels.append(label)
        return labels

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        labels = self.labels(context.config)
        limit = min(len(labels), context.config.max_hostnames)
        if len(labels) > limit:
            result.warnings.append(
                f"subdomain probe limit ({limit}) reached; {len(labels) - limit} labels ignored"
            )

        resolved: list[str] = []
        resolved_hostnames: list[str] = []
        accepted = 0
        for label in labels[:limit]:
            hostname = f"{label}.{context.target}"
            resolution = resolve_hostname(
                context.resolver,
                hostname,
                include_ipv6=True,
                max_addresses=8,
            )
            result.errors.extend(f"{hostname}: {error}" for error in resolution.errors)
            if not resolution.addresses:
                continue
            resolved.append(hostname)
            if hostname not in resolved_hostnames:
                resolved_hostnames.append(hostname)
            for ip in resolution.addresses:
                if not is_global_ip(ip):
                    continue
                if result.add_observation(
                    self.observation(
                        context,
                        ip,
                        f"likely hostname label {hostname!r} resolves to a public address "
                        "(dictionary hit; naming is not proof of origin)",
                        reference=hostname,
                    )
                ):
                    accepted += 1
        result.metadata.update(
            {
                "labels_probed": limit,
                "hostnames_resolved": resolved,
                "hostnames_with_public_address": resolved_hostnames,
                "accepted": accepted,
            }
        )
        if not accepted:
            result.warnings.append("no public address found for the curated subdomain labels")
        return result
