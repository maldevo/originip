"""Certificate-to-IP dataset pivot (local file or cached remote URL).

Some public datasets map an observed IP:port to the certificate names (SANs)
presented on that port.  Unlike Certificate Transparency logs, these datasets
explicitly associate an address with a certificate observation.  They are
large, so this provider is opt-in and never downloads implicitly.

Two sources are supported:

* ``--ct-dataset`` -- a local kaeferjaeger-style file; and
* ``--ct-dataset-url`` -- one or more remote files.  Remote files are streamed
  to ``<cache-dir>/datasets/`` and reused until ``--ct-dataset-cache-ttl``
  expires.  A failed refresh falls back to a stale cache with a warning.

A hit means the address presented a certificate naming the target at the time
the dataset was produced.  It is still not proof that the address is the
current origin.
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from ..http import USER_AGENT
from ..models import EvidenceClass, is_global_ip, normalize_ip
from .base import Provider, ProviderContext, ProviderResult

_MAX_LINE = 1024 * 1024
_MAX_LINES = 50_000_000
_CHUNK = 1024 * 1024


def _sans_name_target(sans: list[str], target: str) -> bool:
    for raw in sans:
        name = raw.strip().lower().rstrip(".")
        if not name:
            continue
        if name == target:
            return True
        if name.startswith("*."):
            suffix = name[2:]
            # A wildcard certificate for *.example.test covers a label below
            # example.test, not the apex itself.
            if target.endswith("." + suffix):
                return True
    return False


def _parse_line(line: str) -> tuple[str, list[str]] | None:
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    separator = " -- "
    if separator not in text:
        return None
    left, right = text.split(separator, 1)
    right = right.strip()
    if not (right.startswith("[") and right.endswith("]")):
        return None
    if ":" in left:
        left = left.rsplit(":", 1)[0]
    sans = right[1:-1].split()
    if not sans:
        return None
    return left, sans


class CtDatasetProvider(Provider):
    name = "ctdataset"
    evidence_class = EvidenceClass.CERTIFICATE_PIVOT.value
    description = "Certificate-to-IP dataset pivot (local file or cached remote URL)"
    passive = True
    enabled_by_default = False

    def unavailable_reason(self, config) -> str | None:
        if not config.ct_dataset_file and not config.ct_dataset_urls:
            return "no --ct-dataset or --ct-dataset-url supplied"
        if config.ct_dataset_file and not Path(config.ct_dataset_file).expanduser().is_file():
            return f"CT dataset not found: {config.ct_dataset_file}"
        return None

    def _cache_path(self, context: ProviderContext, url: str) -> Path:
        name = Path(urlparse(url).path).name or "dataset.txt"
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        return Path(context.config.cache_dir).expanduser() / "datasets" / f"{digest}-{name}"

    def _fetch_cached(
        self, context: ProviderContext, url: str, result: ProviderResult
    ) -> Path | None:
        destination = self._cache_path(context, url)
        ttl = context.config.ct_dataset_cache_ttl
        if destination.is_file() and ttl > 0:
            age = time.time() - destination.stat().st_mtime
            if age <= ttl:
                result.metadata.setdefault("cache_hits", []).append(url)
                return destination

        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        max_bytes = context.config.ct_dataset_max_bytes
        try:
            request = Request(url, headers={"User-Agent": USER_AGENT})
            with urlopen(request, timeout=max(30.0, context.config.timeout)) as response:
                length = response.headers.get("Content-Length")
                if length and int(length) > max_bytes:
                    raise ValueError(
                        f"dataset is {int(length)} bytes, above the {max_bytes}-byte limit"
                    )
                total = 0
                with temporary.open("wb") as handle:
                    while True:
                        chunk = response.read(_CHUNK)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise ValueError(
                                f"dataset exceeded the {max_bytes}-byte limit"
                            )
                        handle.write(chunk)
            temporary.replace(destination)
            result.metadata.setdefault("downloads", []).append(url)
            return destination
        except Exception as exc:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            if destination.is_file():
                result.warnings.append(
                    f"dataset refresh failed for {url}: {type(exc).__name__}: {exc}; "
                    "using the stale cached copy"
                )
                result.metadata.setdefault("stale_cache", []).append(url)
                return destination
            result.errors.append(
                f"dataset download failed for {url}: {type(exc).__name__}: {exc}"
            )
            return None

    def _scan(
        self,
        context: ProviderContext,
        path: Path,
        label: str,
        result: ProviderResult,
        seen: set[tuple[str, str]],
    ) -> None:
        target = context.target.lower().rstrip(".")
        lines = 0
        matched = 0
        try:
            handle = path.open("r", encoding="utf-8", errors="replace")
        except OSError as exc:
            result.errors.append(f"could not open CT dataset {label}: {exc}")
            return
        with handle:
            for line in handle:
                lines += 1
                if lines > _MAX_LINES:
                    result.warnings.append(
                        f"CT dataset line limit ({_MAX_LINES}) reached; scan of {label} stopped"
                    )
                    break
                if len(line) > _MAX_LINE:
                    continue
                parsed = _parse_line(line)
                if parsed is None:
                    continue
                raw_ip, sans = parsed
                if not _sans_name_target(sans, target):
                    continue
                matched += 1
                ip = normalize_ip(raw_ip)
                if ip is None or not is_global_ip(ip):
                    continue
                if context.cdn_db is not None and context.cdn_db.check_ip(ip) is not None:
                    continue
                key = (ip, label)
                if key in seen:
                    continue
                seen.add(key)
                if result.add_observation(
                    self.observation(
                        context,
                        ip,
                        f"dataset line maps {ip} to a certificate naming {target} "
                        f"(matched SANs: {', '.join(sans[:5])})",
                        reference=f"{label}:{lines}",
                    )
                ):
                    result.metadata["accepted"] = result.metadata.get("accepted", 0) + 1
        result.metadata["lines_scanned"] = result.metadata.get("lines_scanned", 0) + lines
        result.metadata["matched_lines"] = result.metadata.get("matched_lines", 0) + matched

    def collect(self, context: ProviderContext) -> ProviderResult:
        result = ProviderResult(name=self.name)
        seen: set[tuple[str, str]] = set()
        sources = 0
        if context.config.ct_dataset_file:
            path = Path(context.config.ct_dataset_file).expanduser()
            sources += 1
            self._scan(context, path, path.name, result, seen)
        for url in context.config.ct_dataset_urls:
            path = self._fetch_cached(context, url, result)
            if path is None:
                continue
            sources += 1
            self._scan(context, path, path.name, result, seen)
        result.metadata.setdefault("accepted", 0)
        result.metadata["sources_scanned"] = sources
        if not result.observations and not result.errors:
            if result.metadata.get("matched_lines"):
                result.warnings.append(
                    "dataset matches were private, malformed or known CDN addresses"
                )
            else:
                result.warnings.append("no dataset line named the target")
        return result
