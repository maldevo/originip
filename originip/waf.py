"""WAF/CDN detection for the target.

Header heuristics are the default because they need no third-party binary.
The original ``wafw00f`` integration is kept as an optional, explicitly
enabled check.  Detection is advisory: it never proves that a bypass exists.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field

from .http import HttpClient, HttpResponse

_HEADER_RULES = [
    ("cf-ray", "Cloudflare"),
    ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-akamai-transformed", "Akamai"),
    ("akamai-grn", "Akamai"),
    ("x-sucuri-id", "Sucuri"),
    ("x-iinfo", "Imperva Incapsula"),
    ("x-azure-ref", "Azure Front Door"),
    ("x-fastly-request-id", "Fastly"),
    ("x-wa-info", "F5 BIG-IP ASM"),
    ("barra_counter_session", "Barracuda WAF"),
    ("x-datadome", "DataDome"),
    ("x-cdn", "Generic CDN"),
]

_SERVER_RULES = [
    ("cloudflare", "Cloudflare"),
    ("akamaighost", "Akamai"),
    ("sucuri", "Sucuri"),
    ("cloudproxy", "Sucuri"),
    ("incapsula", "Imperva Incapsula"),
    ("big-ip", "F5 BIG-IP"),
    ("barracuda", "Barracuda WAF"),
    ("fastly", "Fastly"),
    ("cloudfront", "Amazon CloudFront"),
    ("edgecast", "Edgio"),
    ("ddos-guard", "DDoS-Guard"),
]

_WAFW00F_PATTERNS = [
    re.compile(r"is behind\s+(.+?)\s+WAF", re.IGNORECASE),
    re.compile(r"seems to be behind\s+(.+?)\s+(?:WAF|web application firewall)", re.IGNORECASE),
]


@dataclass
class WafResult:
    detected: bool = False
    product: str = ""
    method: str = ""
    evidence: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    status_code: int = 0
    baseline: HttpResponse | None = None

    def to_dict(self) -> dict:
        return {
            "detected": self.detected,
            "product": self.product,
            "method": self.method,
            "evidence": list(self.evidence),
            "errors": list(self.errors),
            "status_code": self.status_code,
        }


def detect_waf_from_headers(headers: dict[str, str]) -> tuple[str, list[str]]:
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    evidence: list[str] = []
    product = ""
    for header, name in _HEADER_RULES:
        if header in lowered:
            product = product or name
            evidence.append(f"header {header}: {lowered[header][:120]}")
    server = lowered.get("server", "").lower()
    if server:
        for token, name in _SERVER_RULES:
            if token in server:
                product = product or name
                evidence.append(f"server header: {lowered['server'][:120]}")
                break
    via = lowered.get("via", "").lower()
    for token, name in _SERVER_RULES:
        if token in via:
            product = product or name
            evidence.append(f"via header: {lowered['via'][:120]}")
            break
    return product, evidence


def _run_wafw00f(hostname: str, timeout: float) -> tuple[str, list[str], list[str]]:
    executable = shutil.which("wafw00f")
    if not executable:
        return "", [], ["wafw00f requested but not installed"]
    try:
        completed = subprocess.run(
            [executable, hostname],
            capture_output=True,
            text=True,
            timeout=max(20.0, timeout),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "", [], [f"wafw00f failed: {type(exc).__name__}: {exc}"]
    output = (completed.stdout or "") + "\n" + (completed.stderr or "")
    for pattern in _WAFW00F_PATTERNS:
        match = pattern.search(output)
        if match:
            product = match.group(1).strip()
            if product:
                return product, [f"wafw00f: {product}"], []
    return "", [], ["wafw00f produced no recognized WAF result"]


def detect_waf(
    http: HttpClient,
    hostname: str,
    *,
    enabled: bool = True,
    run_wafw00f: bool = False,
    timeout: float = 10.0,
) -> WafResult:
    """Fetch the target once and inspect headers; optionally run wafw00f."""

    result = WafResult()
    if not enabled:
        result.errors.append("WAF detection disabled")
        return result

    response = http.get(
        f"https://{hostname}/",
        allow_redirects=False,
        timeout=timeout,
    )
    if response.error or not response.status:
        fallback = http.get(
            f"http://{hostname}/",
            allow_redirects=False,
            timeout=timeout,
        )
        if not fallback.error and fallback.status:
            response = fallback
    if response.error and not response.status:
        result.errors.append(f"target request failed: {response.error}")
    else:
        result.baseline = response
        result.status_code = response.status
        product, evidence = detect_waf_from_headers(response.headers)
        if product:
            result.detected = True
            result.product = product
            result.method = "response headers"
            result.evidence.extend(evidence)

    if run_wafw00f and not result.detected:
        product, evidence, errors = _run_wafw00f(hostname, timeout)
        result.errors.extend(errors)
        if product:
            result.detected = True
            result.product = product
            result.method = "wafw00f"
            result.evidence.extend(evidence)
    return result
