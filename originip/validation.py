"""Authorized, scope-checked candidate validation.

The validator only contacts addresses that are explicitly allowlisted and
only sends the hostname already associated with that candidate by discovery.
It performs no scanning, no access-control bypass and no exploitation.

Terminology: a ``VALIDATED`` result means the configured checks (content and
certificate/reverse-DNS correlation) passed under authorization.  It is not
proof that a CDN/WAF can be bypassed for arbitrary clients.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Callable

from .cdn import CdnDatabase
from .config import Config
from .dnsutil import DnsResolver, is_subdomain, reverse_dns
from .models import (
    Candidate,
    EvidenceClass,
    Observation,
    ValidationCheck,
    is_global_ip,
    normalize_ip,
)
from .rate_limit import RateLimiter

MAX_BODY_BYTES = 256 * 1024
USER_AGENT = "OriginIP/2.0 (authorized validation; +https://github.com/maldevo/originip)"


@dataclass
class ScopeDecision:
    allowed: bool
    hostname: str = ""
    reason: str = ""


@dataclass
class CertificateInfo:
    subject: str = ""
    common_name: str = ""
    sans: list[str] = field(default_factory=list)
    not_after: str = ""
    fingerprint_sha256: str = ""
    matched_names: list[str] = field(default_factory=list)

    @property
    def matches_target(self) -> bool:
        return bool(self.matched_names)


@dataclass
class HttpProbe:
    scheme: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    title: str = ""
    body_sample: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and self.status > 0


@dataclass
class ValidationSummary:
    performed: bool = False
    considered: int = 0
    attempted: int = 0
    skipped: int = 0
    check_passes: int = 0
    check_fails: int = 0
    check_errors: int = 0
    check_info: int = 0
    checks_skipped: int = 0
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0

    def to_public_dict(self) -> dict:
        return {
            "performed": self.performed,
            "candidates_considered": self.considered,
            "candidates_attempted": self.attempted,
            "candidates_skipped": self.skipped,
            "checks_passed": self.check_passes,
            "checks_failed": self.check_fails,
            "checks_errored": self.check_errors,
            "checks_info": self.check_info,
            "checks_skipped": self.checks_skipped,
            "errors": list(self.errors),
            "duration_ms": self.duration_ms,
        }


class ScopeEnforcer:
    def __init__(self, config: Config):
        self.config = config
        self.scope = config.scope
        self.target = config.target
        self._networks = self.scope.networks()

    def choose_hostname(self, candidate: Candidate) -> str:
        if self.target in candidate.hostnames:
            return self.target
        for hostname in self.scope.validation_hostnames:
            if hostname in candidate.hostnames:
                return hostname
        return ""

    def check(self, candidate: Candidate) -> ScopeDecision:
        if not self.scope.authorized:
            return ScopeDecision(False, reason="validation requires explicit --authorized acknowledgement")
        if self.config.passive:
            return ScopeDecision(False, reason="passive mode disables active validation")
        hostname = self.choose_hostname(candidate)
        if not hostname:
            return ScopeDecision(
                False,
                reason=(
                    "candidate is not associated with the target hostname in this run; "
                    "add --validate-hostname only for hostnames you are authorized to test"
                ),
            )
        if hostname != self.target and not is_subdomain(hostname, self.target):
            return ScopeDecision(False, hostname=hostname, reason="hostname is outside the target scope")
        ip = normalize_ip(candidate.ip)
        if ip is None:
            return ScopeDecision(False, hostname=hostname, reason="invalid IP address")
        address = ipaddress.ip_address(ip)
        if not is_global_ip(ip) and not self.scope.allow_private:
            return ScopeDecision(
                False,
                hostname=hostname,
                reason=(
                    "address is private, loopback, link-local, multicast or reserved; "
                    "use --allow-private only for lab environments you control"
                ),
            )
        if self.scope.allow_all_candidates:
            return ScopeDecision(True, hostname=hostname)
        if ip in self.scope.allow_ips:
            return ScopeDecision(True, hostname=hostname)
        for network in self._networks:
            if address.version == network.version and address in network:
                return ScopeDecision(True, hostname=hostname)
        return ScopeDecision(
            False,
            hostname=hostname,
            reason="address is not in the explicit allowlist (--allow-ip / --allow-cidr)",
        )


def normalize_html(text: str, limit: int = 20000) -> str:
    import re

    text = re.sub(r"(?is)<script\b.*?</script>", " ", text or "")
    text = re.sub(r"(?is)<style\b.*?</style>", " ", text)
    text = re.sub(r"(?is)<!--.*?-->", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip().lower()
    return text[:limit]


def extract_title(text: str) -> str:
    import re

    match = re.search(r"(?is)<title[^>]*>(.*?)</title>", text or "")
    if not match:
        return ""
    import html

    return re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()[:300]


def content_similarity(baseline: str, candidate: str) -> float:
    baseline_norm = normalize_html(baseline)
    candidate_norm = normalize_html(candidate)
    if not baseline_norm or not candidate_norm:
        return 0.0
    if baseline_norm == candidate_norm:
        return 1.0
    a = baseline_norm[:6000]
    b = candidate_norm[:6000]
    matcher = SequenceMatcher(None, a, b)
    if matcher.real_quick_ratio() < 0.5:
        return matcher.real_quick_ratio()
    return matcher.ratio()


def content_matches(baseline: str, candidate: str, *, threshold: float = 0.85) -> tuple[bool, float, str]:
    baseline_title = extract_title(baseline)
    candidate_title = extract_title(candidate)
    if baseline_title and candidate_title and baseline_title.lower() == candidate_title.lower():
        return True, 1.0, "identical page title"
    similarity = content_similarity(baseline, candidate)
    norm_len = min(len(normalize_html(baseline)), len(normalize_html(candidate)))
    if similarity >= threshold and norm_len >= 200:
        return True, similarity, "text similarity above threshold"
    return False, similarity, "text similarity below threshold or page too small"


def certificate_name_matches(pattern: str, hostname: str) -> bool:
    pattern = str(pattern).strip().lower().rstrip(".")
    hostname = str(hostname).strip().lower().rstrip(".")
    if not pattern or not hostname:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if not suffix:
            return False
        return hostname.endswith("." + suffix) and hostname.count(".") == suffix.count(".") + 1
    return pattern == hostname


class Validator:
    def __init__(
        self,
        config: Config,
        *,
        resolver: DnsResolver,
        cdn_db: CdnDatabase | None = None,
        baseline_html: str = "",
        progress: Callable[[str], None] | None = None,
        rate_limiter: RateLimiter | None = None,
    ):
        self.config = config
        self.resolver = resolver
        self.cdn_db = cdn_db or CdnDatabase()
        self.baseline_html = baseline_html or ""
        self.progress = progress or (lambda message: None)
        self.scope = ScopeEnforcer(config)
        self.rate_limiter = rate_limiter or RateLimiter(config.rate_limit)

    def validate(self, candidates: list[Candidate]) -> ValidationSummary:
        started = time.monotonic()
        summary = ValidationSummary(considered=len(candidates))
        to_check: list[tuple[Candidate, str]] = []
        for candidate in candidates:
            if candidate.cdn is not None and candidate.cdn.strong:
                candidate.validations.append(
                    ValidationCheck(
                        name="scope",
                        status="skipped",
                        detail="candidate is known CDN/WAF infrastructure",
                        limitation="edge addresses cannot be the hidden origin for the same hostname",
                    )
                )
                summary.skipped += 1
                summary.checks_skipped += 1
                continue
            decision = self.scope.check(candidate)
            if not decision.allowed:
                candidate.validations.append(
                    ValidationCheck(
                        name="scope",
                        status="skipped",
                        detail=decision.reason,
                        limitation="no connection was made",
                    )
                )
                summary.skipped += 1
                summary.checks_skipped += 1
                continue
            to_check.append((candidate, decision.hostname))

        if not to_check:
            summary.duration_ms = int((time.monotonic() - started) * 1000)
            return summary

        summary.performed = True
        self.progress(f"Validating {len(to_check)} in-scope candidate(s)")
        with ThreadPoolExecutor(max_workers=max(1, self.config.concurrency)) as executor:
            futures = {
                executor.submit(self._validate_one, candidate, hostname): candidate
                for candidate, hostname in to_check
            }
            for future in as_completed(futures):
                candidate = futures[future]
                try:
                    checks, errors = future.result()
                except Exception as exc:
                    checks = [
                        ValidationCheck(
                            name="internal",
                            status="error",
                            detail=f"{type(exc).__name__}: {exc}",
                            limitation="unexpected validator failure",
                        )
                    ]
                    errors = [f"{candidate.ip}: {type(exc).__name__}: {exc}"]
                candidate.validations.extend(checks)
                summary.errors.extend(errors)
                summary.attempted += 1
                for check in checks:
                    if check.status == "pass":
                        summary.check_passes += 1
                    elif check.status == "fail":
                        summary.check_fails += 1
                    elif check.status == "error":
                        summary.check_errors += 1
                    elif check.status == "info":
                        summary.check_info += 1
                    else:
                        summary.checks_skipped += 1
                self.progress(
                    f"Validated {candidate.ip}: {candidate.state if candidate.state else 'checks complete'}"
                )
        summary.duration_ms = int((time.monotonic() - started) * 1000)
        return summary

    def _validate_one(self, candidate: Candidate, hostname: str) -> tuple[list[ValidationCheck], list[str]]:
        checks: list[ValidationCheck] = []
        errors: list[str] = []

        rdns_check = self._check_reverse_dns(candidate, hostname)
        checks.append(rdns_check)

        tls_check, cert = self._check_tls(candidate, hostname)
        checks.append(tls_check)
        if tls_check.status == "error":
            errors.append(f"{candidate.ip} TLS: {tls_check.detail}")

        # Observation-only: compare the certificate presented with the
        # associated hostname as SNI against the certificate presented with no
        # SNI at all.  It never sends another hostname and never changes the
        # candidate state or confidence.
        checks.append(self._check_sni(candidate, hostname, cert))

        http_check, probe = self._check_http(candidate, hostname)
        checks.append(http_check)
        if http_check.status == "error":
            errors.append(f"{candidate.ip} HTTP: {http_check.detail}")

        if probe is not None and probe.ok:
            header_cdn = self.cdn_db.check_headers(probe.headers)
            if header_cdn is not None:
                if candidate.cdn is None or candidate.cdn.verdict in {"none", "unknown"}:
                    candidate.cdn = header_cdn
                    candidate.notes.append(
                        f"CDN/WAF header observed on candidate response: {header_cdn.detail}"
                    )
                elif candidate.cdn.provider != header_cdn.provider:
                    candidate.notes.append(
                        f"Additional CDN/WAF header signal: {header_cdn.detail}"
                    )

        if cert is not None and not cert.matches_target:
            candidate.notes.append(
                f"Presented certificate does not cover {hostname}: "
                f"CN={cert.common_name or 'none'} SAN={', '.join(cert.sans[:5]) or 'none'}"
            )

        # Promote successful checks into observations so confidence and exports
        # retain the evidence that supported the conclusion.
        for check in checks:
            if check.status != "pass" or not check.evidence_class:
                continue
            candidate.add_observation(
                Observation(
                    ip=candidate.ip,
                    evidence_class=check.evidence_class,
                    source=check.name,
                    target=hostname,
                    detail=check.detail,
                    active=True,
                )
            )
        return checks, errors

    def _check_reverse_dns(self, candidate: Candidate, hostname: str) -> ValidationCheck:
        started = time.monotonic()
        names = reverse_dns(self.resolver, candidate.ip)
        matched = [name for name in names if name == hostname or is_subdomain(name, hostname)]
        elapsed = int((time.monotonic() - started) * 1000)
        if matched:
            return ValidationCheck(
                name="reverse_dns",
                status="pass",
                detail=f"PTR {matched[0]} matches {hostname} ({elapsed} ms)",
                evidence_class=EvidenceClass.REVERSE_DNS.value,
                limitation="PTR records are operator-controlled and can be stale or misleading",
            )
        detail = "no PTR record" if not names else f"PTR(s) {', '.join(names[:3])} do not match {hostname}"
        return ValidationCheck(
            name="reverse_dns",
            status="fail",
            detail=f"{detail} ({elapsed} ms)",
            limitation="absence of a matching PTR does not rule out an origin",
        )

    def _check_tls(self, candidate: Candidate, hostname: str) -> tuple[ValidationCheck, CertificateInfo | None]:
        if self.config.passive:
            return (
                ValidationCheck(
                    name="tls_certificate",
                    status="skipped",
                    detail="passive mode disables candidate connections",
                    limitation="no connection was made",
                ),
                None,
            )
        started = time.monotonic()
        try:
            cert = fetch_certificate(
                candidate.ip,
                hostname,
                timeout=self.config.timeout,
                limiter=self.rate_limiter,
            )
        except Exception as exc:
            return (
                ValidationCheck(
                    name="tls_certificate",
                    status="error",
                    detail=f"{type(exc).__name__}: {exc}",
                    limitation="certificate inspection requires an authorized TLS connection",
                ),
                None,
            )
        elapsed = int((time.monotonic() - started) * 1000)
        if cert.matches_target:
            return (
                ValidationCheck(
                    name="tls_certificate",
                    status="pass",
                    detail=(
                        f"certificate covers {hostname} via {', '.join(cert.matched_names[:5])}; "
                        f"CN={cert.common_name or 'none'}; sha256={cert.fingerprint_sha256[:16]}... "
                        f"({elapsed} ms)"
                    ),
                    evidence_class=EvidenceClass.TLS_CERTIFICATE.value,
                    limitation=(
                        "shared/misissued/wildcard certificates can cover a hostname without "
                        "the address being its origin; trust was not verified"
                    ),
                ),
                cert,
            )
        return (
            ValidationCheck(
                name="tls_certificate",
                status="fail",
                detail=(
                    f"certificate does not cover {hostname}; "
                    f"CN={cert.common_name or 'none'}; SAN={', '.join(cert.sans[:5]) or 'none'} "
                    f"({elapsed} ms)"
                ),
                limitation="a different vhost or default certificate may still be served at this address",
            ),
            cert,
        )

    def _check_sni(
        self,
        candidate: Candidate,
        hostname: str,
        sni_cert: CertificateInfo | None,
    ) -> ValidationCheck:
        """Record how the candidate behaves with and without SNI.

        This is deliberately ``info`` rather than ``pass``/``fail``/``error``:
        it is an observation that helps a reader interpret the certificate and
        content checks, not an independent origin signal.  Only the address
        already under validation and the hostname already associated with it
        are used.
        """

        if self.config.passive:
            return ValidationCheck(
                name="sni_behavior",
                status="skipped",
                detail="passive mode disables candidate connections",
                limitation="no comparison was made",
            )
        if not self.config.sni_check:
            return ValidationCheck(
                name="sni_behavior",
                status="skipped",
                detail="SNI behavior comparison disabled (--no-sni-check)",
                limitation="no comparison was made",
            )
        if sni_cert is None:
            return ValidationCheck(
                name="sni_behavior",
                status="info",
                detail=(
                    "the TLS handshake with the associated hostname as SNI "
                    "produced no certificate; the no-SNI comparison was skipped"
                ),
                limitation=(
                    "no certificate was obtained even with SNI, so there was "
                    "nothing to compare; this says nothing about SNI support"
                ),
            )
        started = time.monotonic()
        plain_cert: CertificateInfo | None = None
        plain_error = ""
        try:
            plain_cert = fetch_certificate(
                candidate.ip,
                hostname,
                timeout=self.config.timeout,
                limiter=self.rate_limiter,
                send_sni=False,
            )
        except Exception as exc:
            plain_error = f"{type(exc).__name__}: {exc}"
        elapsed = int((time.monotonic() - started) * 1000)
        behavior = describe_sni_behavior(
            hostname,
            sni_cert=sni_cert,
            plain_cert=plain_cert,
            plain_error=plain_error,
        )
        return ValidationCheck(
            name="sni_behavior",
            status="info",
            detail=f"{behavior} ({elapsed} ms)",
            limitation=(
                "SNI behavior is an observation, not proof of origin ownership: a "
                "default or catch-all vhost can serve the same certificate without "
                "SNI. Only the candidate address and its associated hostname are "
                "used; no other SNI values are tried."
            ),
        )

    def _check_http(self, candidate: Candidate, hostname: str) -> tuple[ValidationCheck, HttpProbe | None]:
        if self.config.passive:
            return (
                ValidationCheck(
                    name="http_content",
                    status="skipped",
                    detail="passive mode disables candidate connections",
                    limitation="no connection was made",
                ),
                None,
            )
        if not self.baseline_html:
            return (
                ValidationCheck(
                    name="http_content",
                    status="skipped",
                    detail="no baseline page was available for comparison",
                    limitation="content comparison was not attempted",
                ),
                None,
            )
        started = time.monotonic()
        probe: HttpProbe | None = None
        last_error = ""
        for scheme in ("https", "http"):
            try:
                probe = fetch_page_via_ip(
                    candidate.ip,
                    hostname,
                    scheme,
                    timeout=self.config.timeout,
                    limiter=self.rate_limiter,
                )
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                continue
            if probe.ok:
                break
            last_error = probe.error or f"HTTP {probe.status}"
            probe = None
        elapsed = int((time.monotonic() - started) * 1000)
        if probe is None:
            return (
                ValidationCheck(
                    name="http_content",
                    status="error",
                    detail=f"could not fetch page: {last_error}",
                    limitation="connection or protocol failure; may be filtered",
                ),
                None,
            )

        matched, similarity, reason = content_matches(self.baseline_html, probe.body_sample)
        detail = (
            f"{probe.scheme.upper()} {probe.status}; title={probe.title[:120]!r}; "
            f"similarity={similarity:.3f}; {reason} ({elapsed} ms)"
        )
        return (
            ValidationCheck(
                name="http_content",
                status="pass" if matched else "fail",
                detail=detail,
                evidence_class=EvidenceClass.HTTP_CONTENT.value,
                limitation=(
                    "matching content can come from a catch-all vhost, shared hosting, "
                    "cached copy or a page that is not the origin; dynamic pages may "
                    "produce false negatives"
                ),
            ),
            probe,
        )


def _pinned_http_connection(ip: str, hostname: str, port: int, timeout: float):
    return _PinnedHTTPConnection(ip, port, hostname, timeout)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, ip: str, port: int, hostname: str, timeout: float):
        super().__init__(host=hostname, port=port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, ip: str, port: int, hostname: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host=hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _acquire(limiter: RateLimiter | None) -> None:
    if limiter is not None:
        limiter.acquire()


def fetch_page_via_ip(
    ip: str,
    hostname: str,
    scheme: str,
    *,
    timeout: float,
    limiter: RateLimiter | None = None,
    path: str = "/",
    port: int | None = None,
) -> HttpProbe:
    _acquire(limiter)
    port = int(port or (443 if scheme == "https" else 80))
    if scheme == "https":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = _PinnedHTTPSConnection(ip, port, hostname, timeout, context)
    else:
        connection = _PinnedHTTPConnection(ip, port, hostname, timeout)
    try:
        connection.request(
            "GET",
            path,
            headers={
                "Host": hostname,
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        try:
            body = response.read(MAX_BODY_BYTES)
        except http.client.IncompleteRead as exc:
            body = exc.partial or b""
        headers = {str(k).lower(): str(v) for k, v in response.getheaders()}
        text = body.decode("utf-8", "replace")
        return HttpProbe(
            scheme=scheme,
            status=int(response.status),
            headers=headers,
            title=extract_title(text),
            body_sample=text,
        )
    finally:
        try:
            connection.close()
        except Exception:
            pass


def _parse_certificate(der: bytes) -> CertificateInfo:
    from OpenSSL import crypto  # existing project dependency

    cert = crypto.load_certificate(crypto.FILETYPE_ASN1, der)
    subject = cert.get_subject()
    common_name = ""
    for key, value in subject.get_components():
        if key.decode("ascii", "ignore").upper() == "CN":
            common_name = value.decode("utf-8", "replace")
            break
    sans: list[str] = []
    for index in range(cert.get_extension_count()):
        extension = cert.get_extension(index)
        if extension.get_short_name() == b"subjectAltName":
            for entry in str(extension).split(","):
                entry = entry.strip()
                if entry.lower().startswith("dns:"):
                    sans.append(entry[4:].strip().lower().rstrip("."))
    not_after = cert.get_notAfter().decode("ascii", "ignore") if cert.get_notAfter() else ""
    fingerprint = cert.digest("sha256").decode("ascii")
    return CertificateInfo(
        subject=subject.get_components().__str__(),
        common_name=common_name,
        sans=sans,
        not_after=not_after,
        fingerprint_sha256=fingerprint,
    )


def _certificate_summary(cert: CertificateInfo | None) -> str:
    if cert is None:
        return "no certificate"
    coverage = "covers hostname" if cert.matches_target else "does not cover hostname"
    names = ", ".join(cert.sans[:3]) or "no SAN"
    return (
        f"CN={cert.common_name or 'none'} SAN={names} "
        f"sha256={cert.fingerprint_sha256[:16] or 'unknown'}... ({coverage})"
    )


def describe_sni_behavior(
    hostname: str,
    *,
    sni_cert: CertificateInfo | None,
    plain_cert: CertificateInfo | None,
    plain_error: str = "",
) -> str:
    """Describe the SNI vs no-SNI certificate observation in one sentence."""

    with_sni = f"with SNI {hostname}: {_certificate_summary(sni_cert)}"
    if plain_cert is None:
        reason = plain_error or "no certificate"
        return (
            f"{with_sni}; without SNI: TLS handshake did not complete ({reason}). "
            "The candidate did not serve a default certificate without SNI."
        )
    without_sni = f"without SNI: {_certificate_summary(plain_cert)}"
    if sni_cert is None:
        return (
            f"with SNI {hostname}: no certificate was obtained; {without_sni}. "
            "Only the no-SNI handshake produced a certificate."
        )
    same_certificate = bool(sni_cert.fingerprint_sha256) and (
        sni_cert.fingerprint_sha256 == plain_cert.fingerprint_sha256
    )
    if same_certificate:
        outcome = (
            "identical certificate with and without SNI, so the candidate does "
            "not change identity based on SNI (consistent with a default or "
            "catch-all vhost)"
        )
    elif sni_cert.matches_target and plain_cert.matches_target:
        outcome = (
            "different certificates, but both cover the hostname; the candidate "
            "serves a certificate for it with or without SNI"
        )
    elif sni_cert.matches_target:
        outcome = (
            "different certificates, and only the SNI handshake presents one "
            "covering the hostname (SNI-dependent certificate selection)"
        )
    elif plain_cert.matches_target:
        outcome = (
            "different certificates, and only the no-SNI handshake presents one "
            "covering the hostname"
        )
    else:
        outcome = "different certificates, and neither covers the hostname"
    return f"{with_sni}; {without_sni}; {outcome}"


def fetch_certificate(
    ip: str,
    hostname: str,
    *,
    timeout: float,
    limiter: RateLimiter | None = None,
    send_sni: bool = True,
) -> CertificateInfo:
    _acquire(limiter)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw_socket = socket.create_connection((ip, 443), timeout)
    try:
        # ``server_hostname=None`` suppresses the SNI extension entirely.  The
        # hostname is still used for certificate matching below.
        tls_socket = context.wrap_socket(
            raw_socket, server_hostname=hostname if send_sni else None
        )
        try:
            der = tls_socket.getpeercert(binary_form=True)
        finally:
            tls_socket.close()
    finally:
        try:
            raw_socket.close()
        except Exception:
            pass
    if not der:
        raise ValueError("peer presented no certificate")
    cert = _parse_certificate(der)
    names = [name for name in [cert.common_name, *cert.sans] if name]
    for name in names:
        if certificate_name_matches(name, hostname):
            cert.matched_names.append(name)
    return cert


def validation_was_performed(candidate: Candidate) -> bool:
    return any(check.status in {"pass", "fail", "error"} for check in candidate.validations)
