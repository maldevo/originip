"""DNS helpers with injectable resolvers.

All network access is isolated behind :class:`DnsResolver` so tests and
providers can run deterministically without live DNS.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable, Protocol
from urllib.parse import urlparse

import dns.exception
import dns.resolver

from .models import normalize_ip

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALLOWED_RDTYPES = {"A", "AAAA", "CNAME", "TXT", "PTR", "NS", "MX"}


class DnsError(Exception):
    """Normalized DNS failure with a machine-readable kind."""

    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.kind = kind


class DnsResolver(Protocol):
    def resolve(self, name: str, rdtype: str) -> list[str]:
        ...


def normalize_hostname(value: str) -> str:
    """Normalize a hostname for comparisons.

    Lowercases, strips a trailing dot, accepts a URL or ``host:port`` input,
    rejects whitespace, wildcards and malformed labels.  Raises ``ValueError``
    for anything that is not a plausible DNS hostname.
    """

    if not value:
        raise ValueError("empty hostname")
    text = str(value).strip()
    if "://" in text:
        parsed = urlparse(text)
        text = parsed.hostname or ""
    else:
        # ``example.com:8443/path`` without a scheme.
        text = text.split("/", 1)[0]
        if text.count(":") == 1 and text.rsplit(":", 1)[1].isdigit():
            text = text.rsplit(":", 1)[0]
    text = text.strip().rstrip(".").lower()
    if text.startswith("*."):
        text = text[2:]
    if not text or len(text) > 253 or any(ch.isspace() for ch in text):
        raise ValueError(f"invalid hostname: {value!r}")
    if normalize_ip(text) is not None:
        raise ValueError(f"target must be a hostname, not an IP address: {value!r}")
    try:
        ascii_name = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid internationalized hostname: {value!r}") from exc
    if ascii_name != text and "xn--" not in ascii_name:
        ascii_name = ascii_name.lower()
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise ValueError(f"hostname must be fully qualified: {value!r}")
    for label in labels:
        if not _HOST_LABEL_RE.match(label):
            raise ValueError(f"invalid DNS label {label!r} in {value!r}")
    return ascii_name


def parse_target(value: str) -> str:
    """Convert user input such as ``https://example.com/path`` to a hostname."""

    return normalize_hostname(value)


def is_subdomain(hostname: str, domain: str) -> bool:
    from .models import hostname_matches

    return hostname_matches(hostname, domain)


def reverse_pointer(ip: str) -> str:
    parsed = ipaddress.ip_address(normalize_ip(ip) or ip)
    return parsed.reverse_pointer


class DnsPythonResolver:
    """dnspython-backed resolver with explicit timeouts and search disabled."""

    def __init__(self, timeout: float = 3.0, lifetime: float = 6.0):
        self.timeout = timeout
        self.lifetime = lifetime
        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = lifetime
        self._resolver.search = []

    def resolve(self, name: str, rdtype: str) -> list[str]:
        rdtype = rdtype.upper()
        if rdtype not in _ALLOWED_RDTYPES:
            raise ValueError(f"unsupported record type: {rdtype}")
        try:
            answer = self._resolver.resolve(name, rdtype, lifetime=self.lifetime)
        except dns.resolver.NXDOMAIN as exc:
            raise DnsError(f"NXDOMAIN for {name} {rdtype}", "nxdomain") from exc
        except dns.resolver.NoAnswer as exc:
            raise DnsError(f"no {rdtype} answer for {name}", "no_answer") from exc
        except dns.resolver.NoNameservers as exc:
            raise DnsError(f"no nameservers for {name}", "no_nameservers") from exc
        except dns.exception.Timeout as exc:
            raise DnsError(f"DNS timeout for {name} {rdtype}", "timeout") from exc
        except dns.exception.DNSException as exc:
            raise DnsError(f"DNS error for {name} {rdtype}: {exc}", "error") from exc
        values: list[str] = []
        for record in answer:
            if rdtype == "TXT":
                chunks = getattr(record, "strings", None)
                if chunks is not None:
                    values.append(b"".join(chunks).decode("utf-8", "replace"))
                else:
                    values.append(str(record).strip('"'))
            elif rdtype == "MX":
                preference = getattr(record, "preference", 0)
                exchange = getattr(record, "exchange", record)
                values.append(f"{preference} {str(exchange).rstrip('.')}")
            else:
                values.append(str(record).rstrip("."))
        return values


@dataclass
class DnsResolution:
    hostname: str
    addresses: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.addresses)

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "addresses": list(self.addresses),
            "cnames": list(self.cnames),
            "errors": list(self.errors),
        }


def resolve_hostname(
    resolver: DnsResolver,
    hostname: str,
    *,
    include_ipv6: bool = True,
    max_addresses: int = 64,
) -> DnsResolution:
    """Resolve A/AAAA/CNAME records, tolerating partial failures."""

    result = DnsResolution(hostname=hostname)
    seen: set[str] = set()
    for rdtype in ("A", "AAAA", "CNAME"):
        if rdtype == "AAAA" and not include_ipv6:
            continue
        try:
            values = resolver.resolve(hostname, rdtype)
        except DnsError as exc:
            # NODATA for AAAA/CNAME is normal; only record unexpected failures.
            if exc.kind not in {"no_answer", "nxdomain"}:
                result.errors.append(f"{rdtype}: {exc}")
            continue
        except Exception as exc:  # provider/resolver adapters must not crash a run
            result.errors.append(f"{rdtype}: {type(exc).__name__}: {exc}")
            continue
        for value in values:
            if rdtype == "CNAME":
                try:
                    cname = normalize_hostname(value)
                except ValueError:
                    continue
                if cname not in result.cnames:
                    result.cnames.append(cname)
                continue
            normalized = normalize_ip(value)
            if normalized and normalized not in seen:
                seen.add(normalized)
                if len(result.addresses) < max_addresses:
                    result.addresses.append(normalized)
                else:
                    result.errors.append(f"address limit ({max_addresses}) reached")
    return result


def resolve_addresses(
    resolver: DnsResolver,
    hostname: str,
    *,
    include_ipv6: bool = True,
    max_addresses: int = 64,
) -> list[str]:
    return resolve_hostname(
        resolver, hostname, include_ipv6=include_ipv6, max_addresses=max_addresses
    ).addresses


def reverse_dns(resolver: DnsResolver, ip: str) -> list[str]:
    """PTR lookup through the injected resolver (no direct connection)."""

    try:
        pointer = reverse_pointer(ip)
    except ValueError:
        return []
    try:
        names = resolver.resolve(pointer, "PTR")
    except DnsError:
        return []
    except Exception:
        return []
    cleaned: list[str] = []
    for name in names:
        try:
            cleaned.append(normalize_hostname(name))
        except ValueError:
            continue
    return cleaned


def parse_spf_addresses(records: Iterable[str], max_entries: int = 4096) -> tuple[list[str], list[str]]:
    """Extract ip4/ip6 mechanisms from SPF records without expanding ranges.

    Baseline behavior iterated every host in a network; this returns network
    strings as-is and caps the number of entries.  Returns ``(addresses,
    warnings)``.  Addresses are canonical CIDR strings for networks and plain
    IP strings for single hosts.
    """

    addresses: list[str] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for record in records:
        if not str(record).lower().startswith("v=spf1"):
            continue
        for part in str(record).split():
            lowered = part.lower()
            if not (lowered.startswith("ip4:") or lowered.startswith("ip6:")):
                continue
            value = part.split(":", 1)[1].strip()
            try:
                if "/" in value:
                    network = ipaddress.ip_network(value, strict=False)
                    entry = str(network)
                else:
                    entry = str(ipaddress.ip_address(value))
            except ValueError:
                warnings.append(f"ignored malformed SPF mechanism: {part}")
                continue
            if entry in seen:
                continue
            if len(addresses) >= max_entries:
                warnings.append(f"SPF entry limit ({max_entries}) reached")
                return addresses, warnings
            seen.add(entry)
            addresses.append(entry)
    return addresses, warnings


def network_address_count(value: str) -> int:
    """Number of addresses in a CIDR string, used only for reporting."""

    try:
        return ipaddress.ip_network(value, strict=False).num_addresses
    except ValueError:
        return 1
