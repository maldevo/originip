"""SPF-record discovery.

SPF lists mail-sending infrastructure.  Those addresses are often unrelated
to web origins, so each address receives the low-weight ``spf`` evidence
class and is never expanded from a network into individual hosts (the
baseline expanded whole ranges, which could hang the tool on a /8).
"""

from __future__ import annotations

from ..dnsutil import DnsError, parse_spf_addresses, resolve_hostname
from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult


class SpfProvider(Provider):
    name = "spf"
    evidence_class = EvidenceClass.SPF.value
    description = "Parse ip4/ip6 mechanisms from the target's SPF record (networks are not expanded)"
    passive = True

    max_includes = 10
    max_depth = 2

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        records = self._txt_records(context, context.target, result)
        spf_records = [record for record in records if record.lower().startswith("v=spf1")]
        if not spf_records:
            result.warnings.append(f"no SPF record found for {context.target}")
        else:
            self._collect_from_records(context, spf_records, result, depth=0, seen={context.target})
        result.metadata["spf_record_count"] = len(spf_records)
        self._collect_mx(context, result)
        return result

    def _collect_mx(self, context: ProviderContext, result: ProviderResult) -> None:
        """Resolve MX targets and record their public addresses.

        Mail servers are usually not fronted by the website's CDN, but they are
        not necessarily the web origin either.  The observation therefore uses
        the lower-weight ``mx`` evidence class and never expands a whole range.
        """

        try:
            records = context.resolver.resolve(context.target, "MX")
        except DnsError as exc:
            if exc.kind not in {"no_answer", "nxdomain"}:
                result.errors.append(f"MX lookup for {context.target}: {exc}")
            return
        except Exception as exc:
            result.errors.append(
                f"MX lookup for {context.target}: {type(exc).__name__}: {exc}"
            )
            return

        existing = {observation.ip for observation in result.observations}
        targets: list[str] = []
        accepted = 0
        for record in records:
            parts = str(record).split()
            exchange = (parts[-1] if parts else "").strip().rstrip(".").lower()
            if not exchange or exchange in targets:
                continue
            targets.append(exchange)
            resolution = resolve_hostname(
                context.resolver,
                exchange,
                include_ipv6=True,
                max_addresses=16,
            )
            result.errors.extend(f"MX {exchange}: {error}" for error in resolution.errors)
            for ip in resolution.addresses:
                if normalize_ip(ip) is None or ip in existing:
                    continue
                if result.add_observation(
                    self.observation(
                        context,
                        ip,
                        f"MX target {exchange} for {context.target} resolves to {ip}",
                        evidence_class=EvidenceClass.MX.value,
                        reference=exchange,
                    )
                ):
                    existing.add(ip)
                    accepted += 1
        result.metadata["mx_targets"] = targets
        result.metadata["mx_addresses"] = accepted

    def _txt_records(self, context: ProviderContext, name: str, result: ProviderResult) -> list[str]:
        try:
            values = context.resolver.resolve(name, "TXT")
        except DnsError as exc:
            if exc.kind not in {"no_answer", "nxdomain"}:
                result.errors.append(f"TXT lookup for {name}: {exc}")
            return []
        except Exception as exc:
            result.errors.append(f"TXT lookup for {name}: {type(exc).__name__}: {exc}")
            return []
        return [str(value) for value in values]

    def _collect_from_records(
        self,
        context: ProviderContext,
        records: list[str],
        result: ProviderResult,
        *,
        depth: int,
        seen: set[str],
    ) -> None:
        addresses, warnings = parse_spf_addresses(records)
        result.warnings.extend(warnings)
        networks = result.metadata.setdefault("networks", [])
        for entry in addresses:
            if "/" in entry:
                if entry not in networks:
                    networks.append(entry)
                result.warnings.append(
                    f"SPF network {entry} was recorded but not expanded into candidate hosts"
                )
                continue
            ip = normalize_ip(entry)
            if ip is None:
                continue
            result.add_observation(
                self.observation(
                    context,
                    ip,
                    f"SPF mechanism for {context.target}",
                    reference=context.target,
                )
            )

        if depth >= self.max_depth:
            return
        includes = []
        for record in records:
            for part in record.split():
                if part.lower().startswith("include:"):
                    includes.append(part.split(":", 1)[1].strip().rstrip("."))
        if len(seen) + len(includes) > self.max_includes:
            result.warnings.append(
                f"SPF include limit ({self.max_includes}) reached; remaining includes ignored"
            )
            includes = includes[: max(0, self.max_includes - len(seen))]
        for include in includes:
            if not include or include in seen:
                continue
            seen.add(include)
            nested_records = self._txt_records(context, include, result)
            nested_spf = [r for r in nested_records if r.lower().startswith("v=spf1")]
            if nested_spf:
                self._collect_from_records(
                    context, nested_spf, result, depth=depth + 1, seen=seen
                )
