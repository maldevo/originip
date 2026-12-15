"""Provider interface.

A provider returns timestamped observations and/or hostnames.  It never
touches candidate IP addresses directly, and it must return structured
errors rather than raising for expected failures.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..cdn import CdnDatabase
from ..config import Config
from ..dnsutil import DnsResolver
from ..http import HttpClient
from ..models import Observation

#: Maximum number of observations a provider may return for one run.  Keeps
#: a hostile or broken API from exhausting memory or overwhelming validation.
MAX_OBSERVATIONS_PER_PROVIDER = 2000


@dataclass
class ProviderContext:
    target: str
    http: HttpClient
    resolver: DnsResolver
    config: Config
    favicon_hashes: list[int] = field(default_factory=list)
    cdn_db: CdnDatabase | None = None
    logger: Any = None

    @property
    def passive(self) -> bool:
        return self.config.passive


@dataclass
class ProviderResult:
    name: str
    observations: list[Observation] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    hostname_evidence: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: bool = False
    skip_reason: str = ""
    duration_ms: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def observation_count(self) -> int:
        return len(self.observations)

    def add_observation(self, observation: Observation) -> bool:
        if len(self.observations) >= MAX_OBSERVATIONS_PER_PROVIDER:
            if "observation limit reached" not in self.warnings:
                self.warnings.append(
                    f"observation limit ({MAX_OBSERVATIONS_PER_PROVIDER}) reached; "
                    "additional results were ignored"
                )
            return False
        self.observations.append(observation)
        return True

    def add_hostname(self, hostname: str, evidence_class: str = "") -> bool:
        if not hostname or hostname in self.hostnames:
            return False
        if len(self.hostnames) >= MAX_OBSERVATIONS_PER_PROVIDER:
            return False
        self.hostnames.append(hostname)
        if evidence_class:
            self.hostname_evidence[hostname] = evidence_class
        return True

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "observations": self.observation_count,
            "hostnames": len(self.hostnames),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "duration_ms": self.duration_ms,
            "metadata": dict(self.metadata),
        }


class Provider:
    """Base class for discovery providers."""

    name = "provider"
    evidence_class = "unknown"
    description = ""
    requires_key: str | None = None
    passive = True
    enabled_by_default = True

    def unavailable_reason(self, config: Config) -> str | None:
        """Return a human reason when the provider cannot run, else None."""

        if self.requires_key and not config.api_key(self.requires_key):
            return f"missing API key '{self.requires_key}'"
        return None

    def collect(self, context: ProviderContext) -> ProviderResult:  # pragma: no cover
        raise NotImplementedError

    def observation(
        self,
        context: ProviderContext,
        ip: str,
        detail: str,
        *,
        evidence_class: str | None = None,
        reference: str = "",
    ) -> Observation:
        return Observation(
            ip=ip,
            evidence_class=evidence_class or self.evidence_class,
            source=self.name,
            target=context.target,
            detail=detail,
            reference=reference,
        )

    def info(self, config: Config | None = None) -> dict[str, Any]:
        reason = self.unavailable_reason(config) if config is not None else None
        return {
            "name": self.name,
            "description": self.description,
            "evidence_class": self.evidence_class,
            "requires_key": self.requires_key,
            "key_status": (
                "n/a"
                if not self.requires_key
                else ("configured" if config is not None and config.api_key(self.requires_key) else "missing")
            ),
            "available": reason is None,
            "unavailable_reason": reason or "",
            "passive_collection": self.passive,
            "enabled_by_default": self.enabled_by_default,
        }


def parse_records_to_ips(values: Any) -> list[str]:
    """Extract valid, normalized IPs from an arbitrary nested provider value."""

    from ..models import normalize_ip

    found: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for nested in value.values():
                walk(nested)
        elif isinstance(value, (list, tuple, set)):
            for nested in value:
                walk(nested)
        elif isinstance(value, (str, int)):
            ip = normalize_ip(value)
            if ip and ip not in found:
                found.append(ip)

    walk(values)
    return found
