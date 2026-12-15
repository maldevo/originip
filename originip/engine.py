"""Discovery orchestration.

The engine is deliberately separate from validation: discovery can run
passively, produces timestamped evidence, and never connects to a candidate
address.  Validation is an explicit, scope-checked second phase.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable

from .cdn import CdnDatabase
from .config import Config
from .dnsutil import DnsError, DnsPythonResolver, DnsResolver, is_subdomain, normalize_hostname, reverse_dns
from .http import HttpClient
from .models import Candidate, EvidenceClass, Observation, normalize_ip, sort_candidates
from .providers import Provider, ProviderContext, ProviderResult, select_providers


@dataclass
class DiscoveryResult:
    target: str
    candidates: list[Candidate] = field(default_factory=list)
    providers: list[ProviderResult] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    favicon_hashes: list[int] = field(default_factory=list)
    cdn_version: str = "unknown"
    started_at: str = ""
    finished_at: str = ""
    duration_ms: int = 0

    @property
    def observation_count(self) -> int:
        return sum(len(candidate.observations) for candidate in self.candidates)

    @property
    def duplicate_count(self) -> int:
        return sum(candidate.duplicate_observations for candidate in self.candidates)

    @property
    def skipped_provider_count(self) -> int:
        return sum(1 for provider in self.providers if provider.skipped)

    def candidate_by_ip(self) -> dict[str, Candidate]:
        return {candidate.ip: candidate for candidate in self.candidates}

    def stats(self) -> dict[str, Any]:
        return {
            "candidate_count": len(self.candidates),
            "unique_candidate_count": len({candidate.ip for candidate in self.candidates}),
            "observation_count": self.observation_count,
            "duplicate_observation_count": self.duplicate_count,
            "hostname_count": len(self.hostnames),
            "provider_count": len(self.providers),
            "providers_skipped": self.skipped_provider_count,
            "provider_error_count": sum(len(p.errors) for p in self.providers),
            "provider_warning_count": sum(len(p.warnings) for p in self.providers),
        }


class DiscoveryEngine:
    def __init__(
        self,
        config: Config,
        *,
        http: HttpClient | None = None,
        resolver: DnsResolver | None = None,
        cdn_db: CdnDatabase | None = None,
        progress: Callable[[str], None] | None = None,
    ):
        self.config = config
        self.http = http
        self.resolver = resolver or DnsPythonResolver(
            timeout=config.dns_timeout, lifetime=max(config.dns_timeout * 2, 5)
        )
        self._owns_http = http is None
        if self.http is None:
            self.http = HttpClient(
                timeout=config.timeout,
                retries=config.retries,
                rate_limit=config.rate_limit,
                cache=self._make_cache(),
            )
        self.cdn_db = cdn_db or CdnDatabase(
            extra_file=config.cdn_ranges_file or None
        )
        self.progress = progress or (lambda message: None)

    def _make_cache(self):
        if not self.config.use_cache:
            return None
        from .cache import ResponseCache

        return ResponseCache(self.config.cache_dir, ttl=self.config.cache_ttl)

    def close(self) -> None:
        if self._owns_http and self.http is not None:
            self.http.close()

    def run(self) -> DiscoveryResult:
        started = time.monotonic()
        started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        result = DiscoveryResult(
            target=self.config.target,
            started_at=started_at,
            cdn_version=self.cdn_db.version,
        )
        for error in self.cdn_db.errors:
            result.warnings.append(error)

        providers, selection_warnings = select_providers(self.config)
        result.warnings.extend(selection_warnings)
        if not providers:
            result.errors.append("no providers selected")
            result.finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            result.duration_ms = int((time.monotonic() - started) * 1000)
            return result

        context = ProviderContext(
            target=self.config.target,
            http=self.http,
            resolver=self.resolver,
            config=self.config,
            cdn_db=self.cdn_db,
            logger=None,
        )

        self.progress(f"Selected {len(providers)} provider(s)")
        # Favicon hashes are needed by scan-engine providers.  Run the favicon
        # provider first rather than racing it against Shodan.
        favicon_providers = [p for p in providers if p.name == "favicon"]
        other_providers = [p for p in providers if p.name != "favicon"]
        for provider in favicon_providers:
            provider_result = self._run_provider(provider, context)
            result.providers.append(provider_result)
            hashes = provider_result.metadata.get("hashes") or []
            if hashes:
                context.favicon_hashes[:] = list(hashes)
            if not provider_result.skipped:
                self.progress(
                    f"Provider {provider.name} finished in "
                    f"{provider_result.duration_ms / 1000:.1f}s "
                    f"({len(hashes)} hash(es))"
                )
        result.favicon_hashes = list(context.favicon_hashes)

        self.progress(f"Running {len(other_providers)} discovery provider(s)")
        with ThreadPoolExecutor(max_workers=max(1, self.config.concurrency)) as executor:
            futures = {
                executor.submit(self._run_provider, provider, context): provider
                for provider in other_providers
            }
            for future in as_completed(futures):
                provider = futures[future]
                try:
                    provider_result = future.result()
                except Exception as exc:  # defensive: _run_provider already catches
                    provider_result = ProviderResult(
                        name=provider.name,
                        errors=[f"unexpected provider failure: {type(exc).__name__}: {exc}"],
                    )
                result.providers.append(provider_result)
                if provider_result.skipped:
                    if self.config.verbose:
                        self.progress(
                            f"Provider {provider.name} skipped: "
                            f"{provider_result.skip_reason or 'unavailable'}"
                        )
                else:
                    self.progress(
                        f"Provider {provider.name} finished in "
                        f"{provider_result.duration_ms / 1000:.1f}s "
                        f"({provider_result.observation_count} observation(s), "
                        f"{len(provider_result.errors)} error(s))"
                    )

        result.providers.sort(key=lambda item: item.name)
        self._merge(result)
        self._expand_hostnames(result)
        self._annotate_cdn(result)
        result.candidates = sort_candidates(result.candidates)
        result.finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _run_provider(self, provider: Provider, context: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        reason = provider.unavailable_reason(self.config)
        if reason:
            return ProviderResult(
                name=provider.name,
                skipped=True,
                skip_reason=reason,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        try:
            result = provider.collect(context)
        except Exception as exc:
            result = ProviderResult(
                name=provider.name,
                errors=[f"{type(exc).__name__}: {exc}"],
            )
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _merge(self, result: DiscoveryResult) -> None:
        candidates: dict[str, Candidate] = {}
        for provider_result in result.providers:
            result.errors.extend(
                f"{provider_result.name}: {error}" for error in provider_result.errors
            )
            result.warnings.extend(
                f"{provider_result.name}: {warning}" for warning in provider_result.warnings
            )
            for observation in provider_result.observations:
                normalized = normalize_ip(observation.ip)
                if normalized is None:
                    result.errors.append(
                        f"{provider_result.name}: invalid observation IP {observation.ip!r}"
                    )
                    continue
                candidate = candidates.get(normalized)
                if candidate is None:
                    if len(candidates) >= self.config.max_candidates:
                        if "candidate limit reached" not in result.warnings:
                            result.warnings.append(
                                f"candidate limit ({self.config.max_candidates}) reached; "
                                "additional candidates were ignored"
                            )
                        continue
                    candidate = Candidate(ip=normalized)
                    candidates[normalized] = candidate
                candidate.add_observation(observation)
        result.candidates = list(candidates.values())

    def _expand_hostnames(self, result: DiscoveryResult) -> None:
        """Resolve certificate/passive-DNS-derived hostnames through DNS.

        This is DNS-only (no candidate connection) and is bounded by
        ``max_hostnames``.  Only hostnames under the target are resolved;
        third-party CNAME targets are recorded but not expanded.
        """

        provenance: dict[str, str] = {}
        for provider_result in result.providers:
            for hostname in provider_result.hostnames:
                if hostname in provenance:
                    continue
                try:
                    normalized = normalize_hostname(hostname)
                except ValueError:
                    continue
                if normalized == self.config.target or is_subdomain(normalized, self.config.target):
                    provenance[normalized] = provider_result.hostname_evidence.get(
                        normalized, provider_result.hostname_evidence.get(hostname, "")
                    ) or EvidenceClass.PASSIVE_DNS.value

        hostnames = sorted(provenance)[: self.config.max_hostnames]
        if len(provenance) > self.config.max_hostnames:
            result.warnings.append(
                f"hostname resolution limit ({self.config.max_hostnames}) reached; "
                f"{len(provenance) - self.config.max_hostnames} hostnames not resolved"
            )
        result.hostnames = hostnames
        if not hostnames:
            return
        self.progress(f"Resolving {len(hostnames)} certificate/passive hostname(s)")
        candidate_map = {candidate.ip: candidate for candidate in result.candidates}
        with ThreadPoolExecutor(max_workers=max(1, self.config.concurrency)) as executor:
            futures = {
                executor.submit(self._resolve_one, hostname): hostname for hostname in hostnames
            }
            for future in as_completed(futures):
                hostname = futures[future]
                try:
                    addresses, cnames, errors = future.result()
                except Exception as exc:
                    result.errors.append(
                        f"hostname {hostname}: {type(exc).__name__}: {exc}"
                    )
                    continue
                for error in errors:
                    result.errors.append(f"hostname {hostname}: {error}")
                evidence_class = provenance.get(hostname, EvidenceClass.PASSIVE_DNS.value)
                for ip in addresses:
                    candidate = candidate_map.get(ip)
                    if candidate is None:
                        if len(result.candidates) >= self.config.max_candidates:
                            continue
                        candidate = Candidate(ip=ip)
                        result.candidates.append(candidate)
                        candidate_map[ip] = candidate
                    observation = Observation(
                        ip=ip,
                        evidence_class=evidence_class,
                        source=f"{evidence_class}:{hostname}",
                        target=hostname,
                        detail=(
                            f"hostname {hostname} (discovered via {evidence_class}) "
                            f"resolves to {ip}"
                        ),
                        reference=hostname,
                    )
                    candidate.add_observation(observation)
                for cname in cnames:
                    if cname not in result.hostnames and len(result.hostnames) < self.config.max_hostnames:
                        result.hostnames.append(cname)

    def _resolve_one(self, hostname: str) -> tuple[list[str], list[str], list[str]]:
        from .dnsutil import resolve_hostname

        resolution = resolve_hostname(
            self.resolver,
            hostname,
            include_ipv6=True,
            max_addresses=min(64, self.config.max_candidates),
        )
        return resolution.addresses, resolution.cnames, resolution.errors

    def _annotate_cdn(self, result: DiscoveryResult) -> None:
        if not result.candidates:
            return
        self.progress(f"Checking CDN/WAF ownership signals for {len(result.candidates)} candidate(s)")
        current_ips: set[str] = set()
        for provider_result in result.providers:
            if provider_result.name == "dns":
                current_ips.update(provider_result.metadata.get("addresses") or [])

        with ThreadPoolExecutor(max_workers=max(1, self.config.concurrency)) as executor:
            futures = {
                executor.submit(self._cdn_for_candidate, candidate): candidate
                for candidate in result.candidates
            }
            for future in as_completed(futures):
                candidate = futures[future]
                try:
                    ptr_names, assessment, rdns_match = future.result()
                except Exception as exc:
                    result.errors.append(
                        f"CDN assessment for {candidate.ip}: {type(exc).__name__}: {exc}"
                    )
                    continue
                candidate.cdn = assessment
                candidate.currently_resolves = candidate.ip in current_ips
                if rdns_match:
                    candidate.add_observation(
                        Observation(
                            ip=candidate.ip,
                            evidence_class=EvidenceClass.REVERSE_DNS.value,
                            source="reverse_dns",
                            target=rdns_match,
                            detail=f"PTR {rdns_match} matches target {self.config.target}",
                            reference=rdns_match,
                        )
                    )
                if candidate.currently_resolves:
                    candidate.notes.append(
                        "This address is the target's current public resolution. "
                        "If a WAF/CDN is detected, it is an edge address rather than a hidden origin."
                    )

    def _cdn_for_candidate(
        self, candidate: Candidate
    ) -> tuple[list[str], Any, str]:
        try:
            ptr_names = reverse_dns(self.resolver, candidate.ip)
        except Exception:
            ptr_names = []
        assessment = self.cdn_db.assess(
            candidate.ip,
            ptr_names=ptr_names,
            resolver=self.resolver,
            asn_lookup=self.config.cdn_asn_lookup,
        )
        rdns_match = ""
        for name in ptr_names:
            try:
                normalized = normalize_hostname(name)
            except ValueError:
                continue
            if normalized == self.config.target or is_subdomain(normalized, self.config.target):
                rdns_match = normalized
                break
        return ptr_names, assessment, rdns_match


# Re-export DnsError for callers that build custom resolvers.
_ = DnsError
