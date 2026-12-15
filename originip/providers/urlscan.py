"""URLScan.io search provider."""

from __future__ import annotations

from ..dnsutil import is_subdomain, normalize_hostname
from ..models import EvidenceClass, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_SEARCH = "https://urlscan.io/api/v1/search/"


class UrlScanProvider(Provider):
    name = "urlscan"
    evidence_class = EvidenceClass.SEARCH_ENGINE.value
    description = "URLScan.io public scan search"
    passive = True

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        response = context.http.get(
            _SEARCH,
            params={"q": f"domain:{context.target}", "size": "100"},
            timeout=max(15.0, context.config.timeout),
        )
        if response.error:
            result.errors.append(f"URLScan request failed: {response.error}")
            return result
        if response.status == 429:
            result.errors.append("URLScan rate limit reached (HTTP 429)")
            return result
        if response.status != 200:
            result.errors.append(f"URLScan returned HTTP {response.status}")
            return result
        try:
            payload = response.json()
        except ValueError as exc:
            result.errors.append(f"URLScan returned malformed JSON: {exc}")
            return result
        if not isinstance(payload, dict):
            result.errors.append("URLScan returned an unexpected JSON type")
            return result
        entries = payload.get("results")
        if entries is None:
            result.warnings.append("URLScan returned no 'results' field")
            entries = []
        if not isinstance(entries, list):
            result.errors.append("URLScan 'results' is not a list")
            return result

        accepted = 0
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            page = entry.get("page")
            if not isinstance(page, dict):
                continue
            ip = normalize_ip(page.get("ip"))
            if ip is None:
                continue
            detail = "URLScan page observation"
            if entry.get("task", {}).get("url"):
                detail += f" ({str(entry['task']['url'])[:160]})"
            if result.add_observation(
                self.observation(
                    context,
                    ip,
                    detail,
                    reference=str(entry.get("result") or entry.get("_id") or ""),
                )
            ):
                accepted += 1
            task = entry.get("task")
            if isinstance(task, dict):
                try:
                    hostname = normalize_hostname(str(task.get("url", "")))
                except ValueError:
                    hostname = ""
                if hostname and (
                    hostname == context.target or is_subdomain(hostname, context.target)
                ):
                    result.add_hostname(hostname, EvidenceClass.SEARCH_ENGINE.value)
        result.metadata["results"] = len(entries)
        result.metadata["accepted"] = accepted
        return result
