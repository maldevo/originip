"""Configuration loading and validation.

Secrets come from environment variables first, then a plain ``key=value``
file.  Nothing in this module prints secret values.  Runtime settings are
kept separate from credentials so a run record can be published safely.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import normalize_ip

PROVIDER_KEY_NAMES = (
    "shodan",
    "viewdns",
    "securitytrails",
    "virustotal",
    "alienvault",
    "whoisfreaks",
    "chaos",
    "fullhunt",
    "zoomeye",
    "greynoise",
    "censys",
    "certspotter",
)

ENV_KEYS = {
    "shodan": "ORIGINIP_SHODAN_KEY",
    "viewdns": "ORIGINIP_VIEWDNS_KEY",
    "securitytrails": "ORIGINIP_SECURITYTRAILS_KEY",
    "virustotal": "ORIGINIP_VIRUSTOTAL_KEY",
    "alienvault": "ORIGINIP_ALIENVAULT_KEY",
    "whoisfreaks": "ORIGINIP_WHOISFREAKS_KEY",
    "chaos": "ORIGINIP_CHAOS_KEY",
    "fullhunt": "ORIGINIP_FULLHUNT_KEY",
    "zoomeye": "ORIGINIP_ZOOMEYE_KEY",
    "greynoise": "ORIGINIP_GREYNOISE_KEY",
    "censys": "ORIGINIP_CENSYS_KEY",
    "certspotter": "ORIGINIP_CERTSPOTTER_KEY",
}

DEFAULT_CONFIG_FILE = "APIs.conf"
DEFAULT_CACHE_DIR = os.path.join(
    os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "originip"
)


class ScopeError(ValueError):
    """Raised when validation is requested without an authorized scope."""


def default_results_dir() -> str:
    return str(Path.cwd() / "results")


def load_key_file(path: str | Path | None) -> dict[str, str]:
    """Parse ``key=value`` lines.  Missing files are not an error."""

    if path is None:
        return {}
    candidate = Path(path).expanduser()
    if not candidate.exists():
        return {}
    values: dict[str, str] = {}
    try:
        for line in candidate.read_text(encoding="utf-8").splitlines():
            text = line.strip()
            if not text or text.startswith("#") or "=" not in text:
                continue
            key, value = text.split("=", 1)
            values[key.strip().lower()] = value.strip()
    except OSError:
        return {}
    return values


@dataclass
class ProviderKeys:
    values: dict[str, str] = field(default_factory=dict)

    def get(self, name: str) -> str:
        return self.values.get(name, "").strip()

    def present(self, name: str) -> bool:
        return len(self.get(name)) > 0

    def redacted(self) -> dict[str, str]:
        return {name: ("configured" if self.present(name) else "missing") for name in PROVIDER_KEY_NAMES}

    def __len__(self) -> int:
        return sum(1 for name in PROVIDER_KEY_NAMES if self.present(name))


def load_keys(config_file: str | Path | None = None) -> ProviderKeys:
    file_values = load_key_file(config_file)
    values: dict[str, str] = {}
    for name in PROVIDER_KEY_NAMES:
        env_value = os.environ.get(ENV_KEYS[name], "").strip()
        values[name] = env_value or file_values.get(name, "").strip()
    return ProviderKeys(values)


@dataclass
class ScopeConfig:
    authorized: bool = False
    allow_ips: set[str] = field(default_factory=set)
    allow_cidrs: list[str] = field(default_factory=list)
    allow_all_candidates: bool = False
    allow_private: bool = False
    validation_hostnames: set[str] = field(default_factory=set)

    def networks(self) -> list[ipaddress._BaseNetwork]:
        networks = []
        for cidr in self.allow_cidrs:
            try:
                networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue
        return networks

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "authorized": self.authorized,
            "allow_ips": sorted(self.allow_ips),
            "allow_cidrs": list(self.allow_cidrs),
            "allow_all_candidates": self.allow_all_candidates,
            "allow_private": self.allow_private,
            "validation_hostnames": sorted(self.validation_hostnames),
        }


@dataclass
class Config:
    target: str = ""
    mode: str = "active"  # active | passive
    config_file: str = DEFAULT_CONFIG_FILE
    keys: ProviderKeys = field(default_factory=ProviderKeys)

    timeout: float = 10.0
    dns_timeout: float = 3.0
    retries: int = 2
    concurrency: int = 5
    rate_limit: float = 2.0
    max_candidates: int = 500
    max_hostnames: int = 200

    cache_dir: str = DEFAULT_CACHE_DIR
    cache_ttl: int = 3600
    use_cache: bool = True

    results_dir: str = field(default_factory=default_results_dir)
    quiet: bool = False
    verbose: bool = False
    json_stdout: bool = False
    make_report: bool = False

    scope: ScopeConfig = field(default_factory=ScopeConfig)
    include_providers: set[str] = field(default_factory=set)
    exclude_providers: set[str] = field(default_factory=set)

    cdn_ranges_file: str = ""
    cdn_asn_lookup: bool = False
    wafw00f: bool = False
    favicon: bool = True
    sni_check: bool = True

    # Passive, keyless discovery controls.
    subdomain_discovery: bool = True
    split_dns_discovery: bool = True
    txt_leak_discovery: bool = True
    subdomain_wordlist: str = ""
    email_file: str = ""
    email_max_ips: int = 100
    ct_dataset_file: str = ""
    ct_dataset_urls: list[str] = field(default_factory=list)
    ct_dataset_cache_ttl: int = 86400
    ct_dataset_max_bytes: int = 1_500_000_000

    def api_key(self, name: str) -> str:
        return self.keys.get(name)

    @property
    def passive(self) -> bool:
        return self.mode == "passive"

    def validate(self) -> None:
        """Raise ``ValueError`` for settings that cannot be used safely."""

        if self.mode not in {"active", "passive"}:
            raise ValueError("mode must be 'active' or 'passive'")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        if self.retries < 0:
            raise ValueError("retries cannot be negative")
        if not 1 <= self.concurrency <= 32:
            raise ValueError("concurrency must be between 1 and 32")
        if self.rate_limit < 0:
            raise ValueError("rate_limit cannot be negative")
        if not 1 <= self.max_candidates <= 10000:
            raise ValueError("max_candidates must be between 1 and 10000")
        if not 1 <= self.max_hostnames <= 2000:
            raise ValueError("max_hostnames must be between 1 and 2000")
        if self.cache_ttl < 0:
            raise ValueError("cache_ttl cannot be negative")
        if not 1 <= self.email_max_ips <= 1000:
            raise ValueError("email_max_ips must be between 1 and 1000")
        if self.email_file:
            path = Path(self.email_file).expanduser()
            if not path.is_file():
                raise ValueError(f"email file not found: {self.email_file}")
        if self.ct_dataset_file:
            path = Path(self.ct_dataset_file).expanduser()
            if not path.is_file():
                raise ValueError(f"CT dataset file not found: {self.ct_dataset_file}")
        for url in self.ct_dataset_urls:
            if not str(url).startswith(("https://", "http://", "file://")):
                raise ValueError(f"unsupported CT dataset URL scheme: {url}")
        if self.ct_dataset_cache_ttl < 0:
            raise ValueError("ct_dataset_cache_ttl cannot be negative")
        if not 1_000_000 <= self.ct_dataset_max_bytes <= 10_000_000_000:
            raise ValueError("ct_dataset_max_bytes must be between 1 MB and 10 GB")
        if self.subdomain_wordlist:
            path = Path(self.subdomain_wordlist).expanduser()
            if not path.is_file():
                raise ValueError(f"subdomain wordlist not found: {self.subdomain_wordlist}")
        for ip in self.scope.allow_ips:
            if normalize_ip(ip) is None:
                raise ValueError(f"invalid allowlisted IP: {ip}")
        for cidr in self.scope.allow_cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid allowlisted CIDR: {cidr}") from exc
        if self.scope.authorized and not (
            self.scope.allow_all_candidates
            or self.scope.allow_ips
            or self.scope.allow_cidrs
        ):
            raise ScopeError(
                "authorized validation requires an explicit allowlist: "
                "pass --allow-ip, --allow-cidr, or --allow-all-candidates"
            )

    def public_dict(self) -> dict[str, Any]:
        """Configuration safe to publish in a run record."""

        return {
            "mode": self.mode,
            "timeout_seconds": self.timeout,
            "dns_timeout_seconds": self.dns_timeout,
            "retries": self.retries,
            "concurrency": self.concurrency,
            "rate_limit_per_second": self.rate_limit,
            "max_candidates": self.max_candidates,
            "max_hostnames": self.max_hostnames,
            "cache_enabled": self.use_cache and self.cache_ttl > 0,
            "cache_ttl_seconds": self.cache_ttl,
            "providers_included": sorted(self.include_providers),
            "providers_excluded": sorted(self.exclude_providers),
            "favicon_discovery": self.favicon,
            "subdomain_discovery": self.subdomain_discovery,
            "split_dns_discovery": self.split_dns_discovery,
            "txt_leak_discovery": self.txt_leak_discovery,
            "email_header_discovery": bool(self.email_file),
            "ct_dataset_configured": bool(self.ct_dataset_file),
            "ct_dataset_url_count": len(self.ct_dataset_urls),
            "ct_dataset_cache_ttl_seconds": self.ct_dataset_cache_ttl,
            "cdn_asn_lookup": self.cdn_asn_lookup,
            "wafw00f_enabled": self.wafw00f,
            "sni_check_enabled": self.sni_check,
            "scope": self.scope.to_public_dict(),
            "api_keys": self.keys.redacted(),
        }


def parse_allow_ips(values: list[str]) -> set[str]:
    parsed: set[str] = set()
    for value in values:
        for part in str(value).split(","):
            part = part.strip()
            if not part:
                continue
            normalized = normalize_ip(part)
            if normalized is None:
                raise ValueError(f"invalid IP in allowlist: {part!r}")
            parsed.add(normalized)
    return parsed
