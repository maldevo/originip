"""Provider registry and selection."""

from __future__ import annotations

import difflib

from ..config import Config
from .alienvault import AlienVaultProvider
from .base import Provider, ProviderContext, ProviderResult
from .certspotter import CertSpotterProvider
from .chaos import ChaosProvider
from .crtsh import CrtShProvider
from .ctdataset import CtDatasetProvider
from .dnshistory import DnsHistoryProvider
from .dns import DnsProvider
from .emailheader import EmailHeaderProvider
from .favicon import FaviconProvider
from .fullhunt import FullHuntProvider
from .greynoise import GreyNoiseProvider
from .securitytrails import SecurityTrailsProvider
from .shodan import ShodanProvider
from .spf import SpfProvider
from .splitdns import SplitDnsProvider
from .subdomain import SubdomainProvider
from .txtleak import TxtLeakProvider
from .urlscan import UrlScanProvider
from .viewdns import ViewDnsProvider
from .virustotal import VirusTotalProvider
from .zoomeye import ZoomEyeProvider

__all__ = [
    "Provider",
    "ProviderContext",
    "ProviderResult",
    "all_providers",
    "provider_map",
    "provider_names",
    "provider_help_text",
    "select_providers",
    "validate_provider_names",
    "PROVIDER_KEYWORDS",
    "DnsProvider",
    "SubdomainProvider",
    "SplitDnsProvider",
    "SpfProvider",
    "TxtLeakProvider",
    "CrtShProvider",
    "CertSpotterProvider",
    "FaviconProvider",
    "ShodanProvider",
    "ViewDnsProvider",
    "SecurityTrailsProvider",
    "VirusTotalProvider",
    "UrlScanProvider",
    "AlienVaultProvider",
    "DnsHistoryProvider",
    "ChaosProvider",
    "FullHuntProvider",
    "ZoomEyeProvider",
    "GreyNoiseProvider",
    "EmailHeaderProvider",
    "CtDatasetProvider",
]


def all_providers() -> list[Provider]:
    return [
        DnsProvider(),
        SubdomainProvider(),
        SplitDnsProvider(),
        SpfProvider(),
        TxtLeakProvider(),
        CrtShProvider(),
        CertSpotterProvider(),
        ShodanProvider(),
        ViewDnsProvider(),
        SecurityTrailsProvider(),
        VirusTotalProvider(),
        UrlScanProvider(),
        AlienVaultProvider(),
        DnsHistoryProvider(),
        ChaosProvider(),
        FullHuntProvider(),
        ZoomEyeProvider(),
        GreyNoiseProvider(),
        FaviconProvider(),
        EmailHeaderProvider(),
        CtDatasetProvider(),
    ]


def provider_map() -> dict[str, Provider]:
    return {provider.name: provider for provider in all_providers()}


#: Accepted keywords in ``--providers`` / ``--exclude-providers``.
PROVIDER_KEYWORDS = {"all", "default"}


def provider_names() -> list[str]:
    """Return the runnable provider names in registry order."""

    return [provider.name for provider in all_providers()]


def validate_provider_names(include: set[str], exclude: set[str]) -> None:
    """Raise ``ValueError`` with a helpful message for unknown provider names."""

    known = set(provider_names())
    unknown = sorted((include | exclude) - known - PROVIDER_KEYWORDS)
    if not unknown:
        return
    lines = [
        f"unknown provider name(s): {', '.join(unknown)}",
        "available providers: " + ", ".join(sorted(known)),
    ]
    suggestions = []
    for name in unknown:
        matches = difflib.get_close_matches(name, known, n=2, cutoff=0.5)
        if matches:
            suggestions.append(f"{name} -> {', '.join(matches)}")
    if suggestions:
        lines.append("did you mean: " + "; ".join(suggestions))
    lines.append("run 'OriginIP.py providers' to see every provider and its key status")
    raise ValueError("\n".join(lines))


def provider_help_text() -> str:
    """Build the provider summary used by ``--help`` epilogs."""

    providers = all_providers()
    default_names = [
        provider.name
        for provider in providers
        if provider.enabled_by_default and not provider.requires_key
    ]
    key_names = [
        f"{provider.name} (key: {provider.requires_key})"
        for provider in providers
        if provider.requires_key
    ]
    opt_in = [provider.name for provider in providers if not provider.enabled_by_default]
    lines = [
        "Providers:",
        f"  default (no key needed): {', '.join(default_names)}",
        f"  enabled when a key is configured: {', '.join(key_names) or 'none'}",
        f"  opt-in only: {', '.join(opt_in) or 'none'}",
        "",
        "  --providers LIST      run only these providers (comma-separated)",
        "  -p all                run every provider",
        "  -p default            run the automatic set (the normal behavior)",
        "  --providers dns,crtsh run DNS and certificate-transparency collection only",
        "  --exclude-providers shodan  skip one provider from the selected set",
        "",
        "  Full list with key status: OriginIP.py providers",
    ]
    return "\n".join(lines)


def _enabled_by_config(provider: Provider, config: Config) -> bool:
    if provider.name == "email_header":
        return bool(config.email_file)
    if provider.name == "ctdataset":
        return bool(config.ct_dataset_file)
    return provider.enabled_by_default


def select_providers(config: Config) -> tuple[list[Provider], list[str]]:
    """Apply include/exclude filters and return warnings for unknown names.

    ``config.include_providers`` accepts two keywords: ``all`` selects every
    registered provider and ``default`` restores the automatic selection.
    """

    providers = all_providers()
    known = {provider.name for provider in providers}
    warnings: list[str] = []
    include = set(config.include_providers)

    if "default" in include:
        include = set()
    run_all = "all" in include
    if run_all:
        include = set()

    for name in sorted((include | set(config.exclude_providers)) - known - PROVIDER_KEYWORDS):
        warnings.append(f"unknown provider ignored: {name}")

    selected = []
    for provider in providers:
        if run_all:
            if provider.name in config.exclude_providers:
                continue
            selected.append(provider)
            continue
        if include:
            if provider.name not in include:
                continue
        elif not _enabled_by_config(provider, config):
            continue
        if provider.name in config.exclude_providers:
            continue
        selected.append(provider)
    return selected, warnings

