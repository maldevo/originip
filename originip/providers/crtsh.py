"""Certificate Transparency hostname discovery via crt.sh."""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass
from .base import Provider, ProviderContext, ProviderResult


class CrtShProvider(Provider):
    name = "crtsh"
    evidence_class = EvidenceClass.CERTIFICATE_TRANSPARENCY.value
    description = "Certificate Transparency logs (crt.sh) for certificate-derived hostnames"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        query = f"%25.{context.target}"
        response = context.http.get(
            "https://crt.sh/",
            params={"q": query, "output": "json", "exclude": "expired"},
            timeout=max(15.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"crt.sh request failed: {response.error}")
            return result
        if response.status != 200:
            result.errors.append(f"crt.sh returned HTTP {response.status}")
            return result
        try:
            entries = response.json()
        except ValueError as exc:
            result.errors.append(f"crt.sh returned malformed JSON: {exc}")
            return result
        if isinstance(entries, dict):
            message = entries.get("error") or entries.get("message") or "unexpected JSON object"
            result.errors.append(f"crt.sh: {message}")
            return result
        if not isinstance(entries, list):
            result.errors.append("crt.sh returned an unexpected JSON type")
            return result

        names: list[str] = []
        for entry in entries[:5000]:
            if not isinstance(entry, dict):
                continue
            candidates = []
            candidates.extend(str(entry.get("name_value", "")).splitlines())
            candidates.append(str(entry.get("common_name", "")))
            for raw_name in candidates:
                name = raw_name.strip()
                if not name or "@" in name:
                    continue
                if name.startswith("*."):
                    name = name[2:]
                try:
                    normalized = normalize_hostname(name)
                except ValueError:
                    continue
                if normalized == context.target or is_subdomain(normalized, context.target):
                    if normalized not in names:
                        names.append(normalized)

        for name in names[: context.config.max_hostnames]:
            result.add_hostname(name, EvidenceClass.CERTIFICATE_TRANSPARENCY.value)
        if len(names) > context.config.max_hostnames:
            result.warnings.append(
                f"certificate hostname limit ({context.config.max_hostnames}) reached; "
                f"{len(names) - context.config.max_hostnames} hostnames ignored"
            )
        result.metadata["entries"] = len(entries)
        result.metadata["candidate_hostnames"] = len(names)
        if not names:
            result.warnings.append("no certificate-derived hostnames found")
        return result
