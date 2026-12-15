"""GreyNoise GNQL metadata pivot.

GreyNoise indexes IPs observed by its sensor network together with reverse-DNS
and organization metadata.  The provider asks for addresses whose rDNS or
organization mentions the target.  This is a telemetry source: a hit is not a
confirmation that the address serves the target's web origin.
"""

from __future__ import annotations

from ..models import EvidenceClass, is_global_ip, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_API = "https://api.greynoise.io/v2/experimental/gnql"


class GreyNoiseProvider(Provider):
    name = "greynoise"
    evidence_class = EvidenceClass.SEARCH_ENGINE.value
    description = "GreyNoise GNQL rDNS/organization telemetry (paid plan required)"
    requires_key = "greynoise"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        key = context.config.api_key("greynoise")
        query = f'metadata.rdns:*{context.target} OR metadata.organization:"{context.target}"'
        accepted = 0
        pages = 0
        seen: set[str] = set()
        scroll = ""
        for _ in range(3):
            params = {"query": query}
            if scroll:
                params["scroll"] = scroll
            response = context.http.get(
                _API,
                params=params,
                headers={"key": key, "Accept": "application/json"},
                cacheable=False,
                timeout=max(20.0, context.config.timeout),
            )
            if response.error:
                result.errors.append(f"GreyNoise request failed: {response.error}")
                break
            if response.status in {401, 402, 403}:
                result.errors.append(
                    f"GreyNoise rejected the key or plan (HTTP {response.status}); "
                    "GNQL search requires a paid plan"
                )
                break
            if response.status == 429:
                result.errors.append("GreyNoise rate limit reached (HTTP 429)")
                break
            if response.status != 200:
                result.errors.append(f"GreyNoise returned HTTP {response.status}")
                break
            try:
                payload = response.json()
            except ValueError as exc:
                result.errors.append(f"GreyNoise returned malformed JSON: {exc}")
                break
            if not isinstance(payload, dict):
                result.errors.append("GreyNoise returned an unexpected JSON type")
                break
            pages += 1
            items = payload.get("data")
            if not isinstance(items, list):
                result.errors.append("GreyNoise 'data' is not a list")
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                ip = normalize_ip(item.get("ip"))
                if ip is None or not is_global_ip(ip):
                    continue
                metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
                rdns = str(metadata.get("rdns") or "")
                organization = str(metadata.get("organization") or "")
                asn = str(metadata.get("asn") or "")
                detail = "GreyNoise GNQL telemetry"
                if rdns:
                    detail += f"; rDNS={rdns[:120]}"
                if organization:
                    detail += f"; org={organization[:80]}"
                if asn:
                    detail += f"; AS{asn}"
                if result.add_observation(
                    self.observation(
                        context,
                        ip,
                        detail,
                        reference="https://viz.greynoise.io/",
                    )
                ):
                    accepted += 1
            scroll = str(payload.get("scroll") or "")
            if payload.get("complete") or not scroll:
                break
        result.metadata.update({"pages": pages, "accepted": accepted})
        if not accepted and not result.errors:
            result.warnings.append("GreyNoise returned no matching addresses")
        return result
