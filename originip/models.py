"""Core data model for OriginIP.

The model is deliberately explicit about what is known and what is not:
a candidate is a set of timestamped observations plus validation checks,
never a bare IP address with a boolean "is origin" flag.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable


class CandidateState(str, Enum):
    """Lifecycle states explained in docs/research-methodology.md."""

    DISCOVERED = "DISCOVERED"
    CORRELATED = "CORRELATED"
    VALIDATED = "VALIDATED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_SUPPORTED = "NOT_SUPPORTED"


class EvidenceClass(str, Enum):
    """Evidence classes used for correlation and confidence.

    Providers that return the same kind of evidence share a class.  Two
    passive-DNS vendors therefore count as one evidence class, not two
    independent confirmations.
    """

    DNS_CURRENT = "dns_current"
    DNS_HISTORICAL = "dns_historical"
    PASSIVE_DNS = "passive_dns"
    CERTIFICATE_TRANSPARENCY = "certificate_transparency"
    CERTIFICATE_PIVOT = "certificate_pivot"
    SEARCH_ENGINE = "search_engine"
    ASSET_INVENTORY = "asset_inventory"
    FAVICON = "favicon"
    SPF = "spf"
    MX = "mx"
    DNS_TXT = "dns_txt"
    SPLIT_DNS = "split_dns"
    EMAIL_HEADER = "email_header"
    REVERSE_DNS = "reverse_dns"
    TLS_CERTIFICATE = "tls_certificate"
    HTTP_CONTENT = "http_content"
    CDN_INFRASTRUCTURE = "cdn_infrastructure"


#: Heuristic evidence weights.  They are *not* probabilities.  Every class is
#: counted at most once per candidate so that many passive-DNS vendors cannot
#: manufacture confidence.  Negative evidence is tracked separately in
#: ``cdn`` and in validation checks; this table only sums positive support.
EVIDENCE_WEIGHTS: dict[str, int] = {
    EvidenceClass.DNS_CURRENT.value: 30,
    EvidenceClass.DNS_HISTORICAL.value: 20,
    EvidenceClass.PASSIVE_DNS.value: 20,
    EvidenceClass.CERTIFICATE_TRANSPARENCY.value: 5,
    EvidenceClass.CERTIFICATE_PIVOT.value: 20,
    EvidenceClass.SEARCH_ENGINE.value: 15,
    EvidenceClass.ASSET_INVENTORY.value: 15,
    EvidenceClass.FAVICON.value: 10,
    EvidenceClass.SPF.value: 5,
    EvidenceClass.MX.value: 8,
    EvidenceClass.DNS_TXT.value: 8,
    EvidenceClass.SPLIT_DNS.value: 25,
    EvidenceClass.EMAIL_HEADER.value: 15,
    EvidenceClass.REVERSE_DNS.value: 15,
    EvidenceClass.TLS_CERTIFICATE.value: 25,
    EvidenceClass.HTTP_CONTENT.value: 30,
    EvidenceClass.CDN_INFRASTRUCTURE.value: 0,
}

#: Classes that describe the same underlying observation are scored as one
#: group at the highest weight in the group.  This prevents, for example,
#: ``dns_current`` and ``split_dns`` from counting the same DNS answer twice.
EVIDENCE_SCORE_GROUPS: dict[str, str] = {
    EvidenceClass.DNS_CURRENT.value: "current-dns",
    EvidenceClass.SPLIT_DNS.value: "current-dns",
    EvidenceClass.DNS_TXT.value: "current-dns",
    EvidenceClass.SPF.value: "email-infrastructure",
    EvidenceClass.MX.value: "email-infrastructure",
    EvidenceClass.CERTIFICATE_TRANSPARENCY.value: "certificate",
    EvidenceClass.CERTIFICATE_PIVOT.value: "certificate",
}

EVIDENCE_LABELS: dict[str, str] = {
    EvidenceClass.DNS_CURRENT.value: "current DNS record",
    EvidenceClass.DNS_HISTORICAL.value: "historical DNS record",
    EvidenceClass.PASSIVE_DNS.value: "passive DNS provider",
    EvidenceClass.CERTIFICATE_TRANSPARENCY.value: "certificate transparency hostname",
    EvidenceClass.CERTIFICATE_PIVOT.value: "certificate-to-IP dataset association",
    EvidenceClass.SEARCH_ENGINE.value: "internet-wide scan engine",
    EvidenceClass.ASSET_INVENTORY.value: "asset inventory hostname",
    EvidenceClass.FAVICON.value: "favicon fingerprint match",
    EvidenceClass.SPF.value: "SPF record address",
    EvidenceClass.MX.value: "MX mail-server address",
    EvidenceClass.DNS_TXT.value: "non-SPF TXT record address",
    EvidenceClass.SPLIT_DNS.value: "split-DNS / partial-proxy sibling",
    EvidenceClass.EMAIL_HEADER.value: "email Received header address",
    EvidenceClass.REVERSE_DNS.value: "reverse DNS match",
    EvidenceClass.TLS_CERTIFICATE.value: "certificate subject/SAN match",
    EvidenceClass.HTTP_CONTENT.value: "HTTP content match",
    EvidenceClass.CDN_INFRASTRUCTURE.value: "CDN/WAF infrastructure evidence",
}

#: Coarse evidence families.  Classes in the same family often share an
#: upstream source (for example, current DNS and a resolved asset-inventory
#: hostname).  They remain separate, visible classes, but the confidence
#: explanation calls out the dependency so readers do not mistake it for
#: independent corroboration.
EVIDENCE_FAMILIES: dict[str, str] = {
    EvidenceClass.DNS_CURRENT.value: "dns",
    EvidenceClass.DNS_HISTORICAL.value: "dns",
    EvidenceClass.PASSIVE_DNS.value: "dns",
    EvidenceClass.CERTIFICATE_TRANSPARENCY.value: "certificate",
    EvidenceClass.CERTIFICATE_PIVOT.value: "certificate",
    EvidenceClass.SEARCH_ENGINE.value: "scan-index",
    EvidenceClass.ASSET_INVENTORY.value: "asset-inventory",
    EvidenceClass.FAVICON.value: "favicon",
    EvidenceClass.SPF.value: "email-infrastructure",
    EvidenceClass.MX.value: "email-infrastructure",
    EvidenceClass.DNS_TXT.value: "dns",
    EvidenceClass.SPLIT_DNS.value: "dns",
    EvidenceClass.EMAIL_HEADER.value: "email-header",
    EvidenceClass.REVERSE_DNS.value: "validation",
    EvidenceClass.TLS_CERTIFICATE.value: "validation",
    EvidenceClass.HTTP_CONTENT.value: "validation",
    EvidenceClass.CDN_INFRASTRUCTURE.value: "cdn",
}


def evidence_family(evidence_class: str) -> str:
    """Return the coarse family used to explain correlated evidence."""

    return EVIDENCE_FAMILIES.get(str(evidence_class), str(evidence_class))


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_ip(value: Any) -> str | None:
    """Return a canonical compressed IP string, or None if invalid.

    Accepts ``str`` and ``ipaddress`` objects.  Bracketed IPv6 literals and
    ``ip:port`` strings are handled only when unambiguous.  Zone identifiers
    are rejected because they are link-local scoped and not usable remotely.
    """

    if value is None:
        return None
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value.compressed
    text = str(value).strip()
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    if "%" in text:
        return None
    # Bare IPv4 with a port (legacy Shodan output stored "ip:port").
    if text.count(":") == 1 and "." in text:
        host, _, port = text.partition(":")
        if port.isdigit() and host.count(".") == 3:
            text = host
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return None


def ip_version(value: str) -> int | None:
    parsed = normalize_ip(value)
    if parsed is None:
        return None
    return ipaddress.ip_address(parsed).version


def is_global_ip(value: str) -> bool:
    """True only for globally routable unicast addresses.

    Private, loopback, link-local, multicast, reserved and unspecified
    addresses are excluded.  This is a safety check, not a routing decision.
    """

    parsed = normalize_ip(value)
    if parsed is None:
        return False
    address = ipaddress.ip_address(parsed)
    return bool(address.is_global and not address.is_multicast)


def hostname_matches(hostname: str, domain: str) -> bool:
    """Dot-boundary suffix match.

    ``notexample.com`` does not match ``example.com``; ``a.example.com`` and
    ``example.com`` do.  Both arguments are normalized (lowercase, trailing
    dot removed).
    """

    host = (hostname or "").strip().lower().rstrip(".")
    base = (domain or "").strip().lower().rstrip(".")
    if not host or not base:
        return False
    return host == base or host.endswith("." + base)


@dataclass
class Observation:
    """One assertion, from one source, at one time."""

    ip: str
    evidence_class: str
    source: str
    target: str
    detail: str
    observed_at: str = field(default_factory=utc_now)
    reference: str = ""
    active: bool = False
    weight: int = 0

    def __post_init__(self) -> None:
        normalized = normalize_ip(self.ip)
        if normalized is None:
            raise ValueError(f"invalid observation IP: {self.ip!r}")
        self.ip = normalized
        self.evidence_class = str(self.evidence_class)
        self.detail = str(self.detail)[:1000]
        self.reference = str(self.reference)[:500]
        if not self.weight:
            self.weight = EVIDENCE_WEIGHTS.get(self.evidence_class, 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "evidence_class": self.evidence_class,
            "source": self.source,
            "target": self.target,
            "detail": self.detail,
            "observed_at": self.observed_at,
            "reference": self.reference,
            "active": self.active,
            "weight": self.weight,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Observation":
        return cls(
            ip=data["ip"],
            evidence_class=data.get("evidence_class", "unknown"),
            source=data.get("source", "unknown"),
            target=data.get("target", ""),
            detail=data.get("detail", ""),
            observed_at=data.get("observed_at") or utc_now(),
            reference=data.get("reference", ""),
            active=bool(data.get("active", False)),
            weight=int(data.get("weight", 0) or 0),
        )


@dataclass
class ValidationCheck:
    """Result of one validation technique.

    ``status`` is one of ``pass``, ``fail``, ``error``, ``skipped``.  A failed
    check is retained: silently discarding failures was a baseline flaw.
    """

    name: str
    status: str
    detail: str
    observed_at: str = field(default_factory=utc_now)
    evidence_class: str = ""
    limitation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "observed_at": self.observed_at,
            "evidence_class": self.evidence_class,
            "limitation": self.limitation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ValidationCheck":
        return cls(
            name=data.get("name", "unknown"),
            status=data.get("status", "error"),
            detail=data.get("detail", ""),
            observed_at=data.get("observed_at") or utc_now(),
            evidence_class=data.get("evidence_class", ""),
            limitation=data.get("limitation", ""),
        )


@dataclass
class CdnAssessment:
    """Result of checking whether an address belongs to CDN/WAF infrastructure."""

    verdict: str = "unknown"  # range | ptr | asn | headers | none | unknown
    confidence: str = "none"  # high | medium | low | none
    provider: str = ""
    detail: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "confidence": self.confidence,
            "provider": self.provider,
            "detail": self.detail,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "CdnAssessment | None":
        if not data:
            return None
        return cls(
            verdict=data.get("verdict", "unknown"),
            confidence=data.get("confidence", "none"),
            provider=data.get("provider", ""),
            detail=data.get("detail", ""),
            source=data.get("source", ""),
        )

    @property
    def strong(self) -> bool:
        """True when the evidence is strong enough to reject the origin claim."""

        if self.verdict in {"range", "ptr"}:
            return self.confidence in {"high", "medium"}
        if self.verdict == "headers":
            return self.confidence == "high"
        return False


@dataclass
class Candidate:
    """A discovered address and all evidence collected about it."""

    ip: str
    observations: list[Observation] = field(default_factory=list)
    validations: list[ValidationCheck] = field(default_factory=list)
    cdn: CdnAssessment | None = None
    state: str = CandidateState.DISCOVERED.value
    confidence_score: int | None = None
    confidence_label: str | None = None
    confidence_explanation: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    duplicate_observations: int = 0
    currently_resolves: bool = False

    def __post_init__(self) -> None:
        normalized = normalize_ip(self.ip)
        if normalized is None:
            raise ValueError(f"invalid candidate IP: {self.ip!r}")
        self.ip = normalized

    @property
    def version(self) -> int:
        return ip_version(self.ip) or 0

    def add_observation(self, observation: Observation) -> bool:
        """Add an observation unless an identical one exists.

        Returns True when added, False for a duplicate.  Duplicates are
        counted for the run metrics but do not inflate confidence.
        """

        if observation.ip != self.ip:
            raise ValueError("observation IP does not match candidate")
        key = (
            observation.evidence_class,
            observation.source,
            observation.target,
            observation.detail,
        )
        for existing in self.observations:
            existing_key = (
                existing.evidence_class,
                existing.source,
                existing.target,
                existing.detail,
            )
            if existing_key == key:
                self.duplicate_observations += 1
                return False
        self.observations.append(observation)
        return True

    @property
    def evidence_classes(self) -> set[str]:
        return {o.evidence_class for o in self.observations}

    @property
    def positive_classes(self) -> set[str]:
        return {
            cls
            for cls in self.evidence_classes
            if EVIDENCE_WEIGHTS.get(cls, 0) > 0
        }

    @property
    def sources(self) -> list[str]:
        return sorted({o.source for o in self.observations})

    @property
    def hostnames(self) -> list[str]:
        return sorted({o.target for o in self.observations if o.target})

    def has_validation(self, name: str, status: str | None = None) -> bool:
        for check in self.validations:
            if check.name == name and (status is None or check.status == status):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "version": self.version,
            "state": self.state,
            "hostnames": self.hostnames,
            "sources": self.sources,
            "evidence_classes": sorted(self.evidence_classes),
            "duplicate_observations": self.duplicate_observations,
            "currently_resolves": self.currently_resolves,
            "confidence": {
                "score": self.confidence_score,
                "label": self.confidence_label,
                "explanation": list(self.confidence_explanation),
            },
            "cdn": self.cdn.to_dict() if self.cdn else None,
            "observations": [o.to_dict() for o in self.observations],
            "validations": [v.to_dict() for v in self.validations],
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Candidate":
        candidate = cls(ip=data["ip"], state=data.get("state", CandidateState.DISCOVERED.value))
        candidate.observations = [
            Observation.from_dict(o) for o in data.get("observations", [])
        ]
        candidate.validations = [
            ValidationCheck.from_dict(v) for v in data.get("validations", [])
        ]
        candidate.cdn = CdnAssessment.from_dict(data.get("cdn"))
        confidence = data.get("confidence") or {}
        candidate.confidence_score = confidence.get("score")
        candidate.confidence_label = confidence.get("label")
        candidate.confidence_explanation = list(confidence.get("explanation") or [])
        candidate.notes = list(data.get("notes") or [])
        candidate.duplicate_observations = int(data.get("duplicate_observations", 0))
        candidate.currently_resolves = bool(data.get("currently_resolves", False))
        return candidate


def sort_candidates(candidates: Iterable[Candidate]) -> list[Candidate]:
    """Stable, address-aware ordering for exports."""

    def key(candidate: Candidate):
        addr = ipaddress.ip_address(candidate.ip)
        return (addr.version, int(addr))

    return sorted(candidates, key=key)
