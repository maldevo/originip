"""CDN/WAF infrastructure detection.

Three signals are supported, in decreasing strength:

1. curated edge CIDR ranges bundled with the tool or supplied by the user;
2. PTR suffixes associated with CDN providers;
3. optional Team Cymru ASN lookup (weak: cloud ASNs also host origins).

HTTP response headers from active validation are an additional signal.
None of these is authoritative.  A strong match prevents a ``VALIDATED``
classification because an edge address cannot be the hidden origin for the
same hostname.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import dns.resolver

from .dnsutil import DnsError, DnsResolver
from .models import CdnAssessment, normalize_ip

_DATA_FILE = Path(__file__).with_name("data") / "cdn_ranges.json"


@dataclass
class _ProviderRanges:
    name: str
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)


class CdnDatabase:
    def __init__(self, extra_file: str | Path | None = None, include_bundled: bool = True):
        self.version = "unknown"
        self.notes = ""
        self.ptr_suffixes: dict[str, list[str]] = {}
        self.asns: dict[str, dict] = {}
        self.providers: dict[str, _ProviderRanges] = {}
        self.errors: list[str] = []
        if include_bundled:
            self._load(_DATA_FILE, required=True)
        if extra_file:
            self._load(Path(extra_file), required=False)

    def _load(self, path: Path, *, required: bool) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            message = f"could not load CDN range file {path}: {exc}"
            if required:
                raise RuntimeError(message) from exc
            self.errors.append(message)
            return
        if not isinstance(data, dict):
            self.errors.append(f"CDN range file {path} is not a JSON object")
            return
        self.version = str(data.get("version", self.version))
        if data.get("notes") and not self.notes:
            self.notes = str(data["notes"])
        for provider, suffixes in (data.get("ptr_suffixes") or {}).items():
            bucket = self.ptr_suffixes.setdefault(str(provider).lower(), [])
            for suffix in suffixes:
                normalized = str(suffix).strip().lower().rstrip(".")
                if normalized and normalized not in bucket:
                    bucket.append(normalized)
        for asn, details in (data.get("asns") or {}).items():
            if isinstance(details, dict):
                self.asns[str(asn)] = {
                    "name": str(details.get("name", "")),
                    "cdn": str(details.get("cdn", "")),
                    "strength": str(details.get("strength", "weak")),
                }
        for provider, details in (data.get("providers") or {}).items():
            name = str(provider).lower()
            bucket = self.providers.setdefault(name, _ProviderRanges(name=name))
            for cidr in (details or {}).get("ranges", []):
                try:
                    network = ipaddress.ip_network(str(cidr), strict=False)
                except ValueError:
                    self.errors.append(f"ignored invalid CDN range {cidr!r} ({name})")
                    continue
                if network not in bucket.networks:
                    bucket.networks.append(network)

    @property
    def range_count(self) -> int:
        return sum(len(provider.networks) for provider in self.providers.values())

    def check_ip(self, ip: str) -> CdnAssessment | None:
        normalized = normalize_ip(ip)
        if normalized is None:
            return None
        address = ipaddress.ip_address(normalized)
        for provider in self.providers.values():
            for network in provider.networks:
                if address.version == network.version and address in network:
                    return CdnAssessment(
                        verdict="range",
                        confidence="high",
                        provider=provider.name,
                        detail=f"{normalized} is inside {network} (approximate {provider.name} edge range)",
                        source=f"curated ranges {self.version}",
                    )
        return None

    def check_ptr(self, names: Iterable[str]) -> CdnAssessment | None:
        for name in names:
            host = str(name).strip().lower().rstrip(".")
            for provider, suffixes in self.ptr_suffixes.items():
                for suffix in suffixes:
                    if host == suffix or host.endswith("." + suffix):
                        return CdnAssessment(
                            verdict="ptr",
                            confidence="medium",
                            provider=provider,
                            detail=f"PTR {host} matches {provider} suffix {suffix}",
                            source="reverse DNS PTR",
                        )
        return None

    def check_headers(self, headers: dict[str, str]) -> CdnAssessment | None:
        lowered = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
        rules = [
            ("cf-ray", "cloudflare", "Cloudflare cf-ray header"),
            ("x-amz-cf-id", "amazon-cloudfront", "CloudFront x-amz-cf-id header"),
            ("x-akamai-transformed", "akamai", "Akamai transformation header"),
            ("x-sucuri-id", "sucuri", "Sucuri request header"),
            ("x-iinfo", "imperva", "Imperva/Incapsula x-iinfo header"),
            ("x-azure-ref", "azure-front-door", "Azure Front Door reference header"),
            ("x-fastly-request-id", "fastly", "Fastly request header"),
            ("x-cdn", "cdn-generic", "X-CDN header"),
        ]
        for header, provider, description in rules:
            if header in lowered:
                return CdnAssessment(
                    verdict="headers",
                    confidence="high",
                    provider=provider,
                    detail=description,
                    source="HTTP response header",
                )
        for header in ("server", "via", "x-powered-by", "x-cache"):
            value = lowered.get(header, "")
            for provider in self.ptr_suffixes:
                token = provider.replace("-", "")
                if token and token in value.replace("-", ""):
                    return CdnAssessment(
                        verdict="headers",
                        confidence="medium",
                        provider=provider,
                        detail=f"{header}: {value[:120]}",
                        source="HTTP response header",
                    )
        return None

    def check_asn(self, ip: str, resolver: DnsResolver) -> CdnAssessment | None:
        try:
            asn, name = lookup_asn(ip, resolver)
        except Exception:
            return None
        details = self.asns.get(str(asn))
        if not details:
            return None
        strength = details.get("strength", "weak")
        return CdnAssessment(
            verdict="asn",
            confidence="medium" if strength == "strong" else "low",
            provider=details.get("cdn", "") or name.lower(),
            detail=f"AS{asn} {details.get('name') or name}"
            + (
                "; cloud ASN membership is weak evidence because origins may also be hosted there"
                if strength != "strong"
                else ""
            ),
            source="Team Cymru ASN lookup",
        )

    def assess(
        self,
        ip: str,
        *,
        ptr_names: Iterable[str] = (),
        headers: dict[str, str] | None = None,
        resolver: DnsResolver | None = None,
        asn_lookup: bool = False,
    ) -> CdnAssessment:
        checks = [
            self.check_ip(ip),
            self.check_ptr(ptr_names),
            self.check_headers(headers or {}),
        ]
        if asn_lookup and resolver is not None:
            checks.append(self.check_asn(ip, resolver))
        for assessment in checks:
            if assessment is not None:
                return assessment
        return CdnAssessment(
            verdict="none",
            confidence="none",
            detail="no match in checked CDN/WAF signals (absence is not proof of origin)",
            source="range/PTR/header/ASN checks",
        )


def _cymru_query(ip: str, zone: str) -> str:
    address = ipaddress.ip_address(normalize_ip(ip) or ip)
    if address.version == 4:
        return ".".join(reversed(str(address).split("."))) + f".{zone}"
    nibbles = address.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + f".{zone}"


def lookup_asn(ip: str, resolver: DnsResolver) -> tuple[int, str]:
    """Return ``(asn, name)`` via Team Cymru DNS.  Raises on failure."""

    zone = "origin.asn.cymru.com" if ":" not in ip else "origin6.asn.cymru.com"
    query = _cymru_query(ip, zone)
    try:
        answers = resolver.resolve(query, "TXT")
    except DnsError:
        raise
    except dns.resolver.DNSException as exc:  # adapter-specific failures
        raise DnsError(f"ASN lookup failed for {ip}: {exc}") from exc
    if not answers:
        raise DnsError(f"no ASN answer for {ip}")
    first = str(answers[0]).strip('"')
    asn_text = first.split("|", 1)[0].strip().split()[0]
    asn = int(asn_text)
    name = ""
    try:
        name_answers = resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT")
        if name_answers:
            parts = str(name_answers[0]).strip('"').split("|")
            if len(parts) >= 5:
                name = parts[4].strip()
    except Exception:
        name = ""
    return asn, name
