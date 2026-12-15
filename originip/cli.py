"""Command-line interface.

The legacy invocation ``python OriginIP.py -u https://target`` is preserved
and mapped to the ``scan`` command.  Progress is written to stderr; with
``--json`` the run document is the only thing written to stdout so it can be
piped safely.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import traceback
from pathlib import Path

from . import SCHEMA_VERSION, __version__
from .cdn import CdnDatabase
from .config import (
    DEFAULT_CACHE_DIR,
    DEFAULT_CONFIG_FILE,
    Config,
    ScopeConfig,
    ScopeError,
    default_results_dir,
    load_keys,
    parse_allow_ips,
)
from .dnsutil import is_subdomain, normalize_hostname, parse_target
from .engine import DiscoveryEngine
from .http import HttpClient
from .models import (
    EVIDENCE_WEIGHTS,
    Candidate,
    CandidateState,
    is_global_ip,
    normalize_ip,
    sort_candidates,
)
from .providers import (
    all_providers,
    provider_help_text,
    validate_provider_names,
)
from .report import export_run, generate_report, write_report
from .research import (
    build_run_record,
    candidates_from_run,
    compare_runs,
    load_run,
    make_run_id,
    validate_run_document,
)
from .validation import Validator, ValidationSummary, validation_was_performed
from .waf import WafResult, detect_waf

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_SCOPE = 3

COMMANDS = {
    "scan",
    "passive",
    "validate",
    "export",
    "report",
    "show",
    "compare",
    "providers",
    "version",
}


def _comma_list(value: str | None) -> set[str]:
    if not value:
        return set()
    return {item.strip() for item in str(value).split(",") if item.strip()}


def _add_provider_epilog(parser: argparse.ArgumentParser) -> None:
    """Give subcommands their own provider reference in ``--help``."""
    parser.epilog = provider_help_text()
    parser.formatter_class = argparse.RawDescriptionHelpFormatter


def _add_discovery_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-u", "--url", "--target", dest="url", help="Target URL or hostname")
    parser.add_argument("positional_target", nargs="?", help=argparse.SUPPRESS)
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_FILE,
        help=f"API key file (default: {DEFAULT_CONFIG_FILE}); environment variables take precedence",
    )
    parser.add_argument(
        "-p",
        "--providers",
        metavar="LIST",
        help=(
            "Only run these providers, comma-separated. 'default' = automatic set, "
            "'all' = every provider. Example: -p dns,crtsh,shodan. "
            "See the Providers section below or run 'OriginIP.py providers'."
        ),
    )
    parser.add_argument(
        "--exclude-providers",
        metavar="LIST",
        help="Comma-separated provider names to skip (example: --exclude-providers shodan,zoomeye)",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds")
    parser.add_argument("--dns-timeout", type=float, default=3.0, help="DNS timeout in seconds")
    parser.add_argument("--retries", type=int, default=2, help="Retries for retryable HTTP failures")
    parser.add_argument("--concurrency", type=int, default=5, help="Concurrent workers (1-32)")
    parser.add_argument("--rate-limit", type=float, default=2.0, help="Requests per second per host (0 disables)")
    parser.add_argument("--max-candidates", type=int, default=500, help="Maximum unique candidates")
    parser.add_argument("--max-hostnames", type=int, default=200, help="Maximum derived hostnames to resolve")
    parser.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help="HTTP response cache directory")
    parser.add_argument("--cache-ttl", type=int, default=3600, help="Cache TTL in seconds")
    parser.add_argument("--no-cache", action="store_true", help="Disable the HTTP response cache")
    parser.add_argument("--cdn-ranges", default="", help="Additional CDN/WAF range JSON file")
    parser.add_argument("--cdn-asn", action="store_true", help="Enable Team Cymru ASN lookup (weak CDN signal)")
    parser.add_argument("--no-favicon", action="store_true", help="Disable favicon discovery")
    parser.add_argument("--no-subdomains", action="store_true", help="Disable curated subdomain resolution")
    parser.add_argument("--no-splitdns", action="store_true", help="Disable split-DNS sibling analysis")
    parser.add_argument("--no-txtleak", action="store_true", help="Disable non-SPF TXT address discovery")
    parser.add_argument("--subdomain-wordlist", default="", help="Extra subdomain labels, one per line")
    parser.add_argument("--email-file", default="", help="Local .eml file to mine for Received: header addresses")
    parser.add_argument("--email-max-ips", type=int, default=100, help="Maximum addresses taken from --email-file")
    parser.add_argument("--ct-dataset", default="", help="Local certificate-to-IP dataset (kaeferjaeger-style lines)")
    parser.add_argument(
        "--ct-dataset-url",
        action="append",
        default=[],
        metavar="URL",
        help="Remote certificate-to-IP dataset URL (repeatable; cached for --ct-dataset-cache-ttl)",
    )
    parser.add_argument("--ct-dataset-cache-ttl", type=int, default=86400, help="Dataset cache TTL in seconds")
    parser.add_argument("--ct-dataset-max-bytes", type=int, default=1_500_000_000, help="Maximum dataset download size")
    parser.add_argument("--no-waf", action="store_true", help="Skip target WAF/CDN header detection")
    parser.add_argument("--wafw00f", action="store_true", help="Also run the optional wafw00f binary")
    parser.add_argument(
        "--results-dir",
        default=default_results_dir(),
        help="Directory for the two JSON outputs per target (default: results)",
    )
    parser.add_argument("--report", action="store_true", help="Also write a Markdown research report")
    parser.add_argument("--json", dest="json_stdout", action="store_true", help="Print the run document to stdout")
    parser.add_argument("--output-file", default="", metavar="PATH", help="Write the full run document to an explicit path")
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress the candidate list and progress output",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable progress messages on stderr",
    )
    parser.add_argument("--verbose", action="store_true", help="Show provider diagnostics and per-candidate evidence")


def _add_scope_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Acknowledge that you own or have written authorization to test the target",
    )
    parser.add_argument(
        "--allow-ip",
        action="append",
        default=[],
        metavar="IP[,IP]",
        help="Explicitly allow a candidate address for validation (repeatable)",
    )
    parser.add_argument(
        "--allow-cidr",
        action="append",
        default=[],
        metavar="CIDR",
        help="Explicitly allow a candidate network for validation (repeatable)",
    )
    parser.add_argument(
        "--allow-all-candidates",
        action="store_true",
        help="Allow every discovered public candidate (still requires --authorized)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/loopback candidates (lab environments only)",
    )
    parser.add_argument(
        "--validate-hostname",
        action="append",
        default=[],
        metavar="HOST",
        help="Additional in-scope hostname to use for validation (repeatable)",
    )
    parser.add_argument(
        "--no-sni-check",
        action="store_true",
        help="Skip the observation-only SNI vs no-SNI certificate comparison",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="OriginIP.py",
        description=(
            "OriginIP 2.0 — evidence-based origin exposure assessment for CDN/WAF-fronted "
            "domains. Use only against assets you are authorized to test."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Quick start:\n"
            "  python OriginIP.py -u example.com\n"
            "      discovery only; no target or candidate traffic\n"
            "  python OriginIP.py providers\n"
            "      list every provider, its key status and what it collects\n"
            "  python OriginIP.py -u example.com -p dns,crtsh,spf\n"
            "      run exactly these providers\n"
            "  python OriginIP.py scan -u example.com --authorized --allow-ip 203.0.113.10\n"
            "      discovery plus authorized validation of that one candidate\n"
            "\n"
            "Output: two JSON files per target in results/:\n"
            "  <target>-run.json         complete evidence, configuration and checks\n"
            "  <target>-candidates.json  short candidate list (IP, confidence, evidence)\n"
            "\n"
            "Commands: scan, passive, validate, export, report, show, compare, providers, version\n"
            "Run 'python OriginIP.py <command> --help' for command-specific options.\n"
            "\n"
            "Use only against assets you own or have written permission to test."
        ),
    )
    parser.add_argument("--version", action="store_true", help="Show version and exit")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="Run discovery and authorized validation")
    _add_discovery_options(scan)
    _add_scope_options(scan)
    scan.add_argument(
        "--passive",
        action="store_true",
        help="Discovery only; make no candidate connections (same as the passive command)",
    )
    _add_provider_epilog(scan)

    passive = subparsers.add_parser("passive", help="Run discovery without any candidate connections")
    _add_discovery_options(passive)
    _add_scope_options(passive)
    passive.add_argument("--passive", action="store_true", help=argparse.SUPPRESS)
    _add_provider_epilog(passive)

    validate = subparsers.add_parser("validate", help="Validate candidates from an existing run document")
    validate.add_argument("--run", required=True, help="Run JSON produced by scan/passive")
    validate.add_argument("--config", default=DEFAULT_CONFIG_FILE)
    validate.add_argument("--timeout", type=float, default=10.0)
    validate.add_argument("--concurrency", type=int, default=5)
    validate.add_argument("--rate-limit", type=float, default=1.0)
    validate.add_argument("--results-dir", default=default_results_dir())
    validate.add_argument("--report", action="store_true")
    validate.add_argument("--json", dest="json_stdout", action="store_true")
    validate.add_argument("--output-file", default="", metavar="PATH")
    validate.add_argument("--quiet", action="store_true")
    validate.add_argument("--no-progress", action="store_true")
    validate.add_argument("--verbose", action="store_true")
    _add_scope_options(validate)

    export = subparsers.add_parser(
        "export",
        help="Write the two JSON outputs for a run document",
        description="Write <target>-run.json and <target>-candidates.json for an existing run.",
    )
    export.add_argument("--run", required=True)
    export.add_argument("--out", help="Output directory (default: alongside the run file)")
    export.add_argument("--json", dest="json_stdout", action="store_true")
    export.add_argument("--quiet", action="store_true")

    report = subparsers.add_parser("report", help="Generate a Markdown research report")
    report.add_argument("--run", required=True)
    report.add_argument("--out", help="Output Markdown path")
    report.add_argument("--json", dest="json_stdout", action="store_true")
    report.add_argument("--quiet", action="store_true")

    show = subparsers.add_parser("show", help="Show evidence for one candidate")
    show.add_argument("--run", required=True)
    show.add_argument("--ip", required=True)
    show.add_argument("--json", dest="json_stdout", action="store_true")

    compare = subparsers.add_parser("compare", help="Compare two run documents")
    compare.add_argument("--older", required=True)
    compare.add_argument("--newer", required=True)
    compare.add_argument("--json", dest="json_stdout", action="store_true")

    providers = subparsers.add_parser("providers", help="List providers and key status")
    providers.add_argument("--config", default=DEFAULT_CONFIG_FILE)
    providers.add_argument("--json", dest="json_stdout", action="store_true")

    subparsers.add_parser("version", help="Show tool, schema and runtime versions")
    return parser


def normalize_argv(argv: list[str]) -> list[str]:
    """Map legacy invocations to the ``scan`` subcommand."""

    if not argv:
        return []
    if argv[0] in COMMANDS or argv[0] in {"-h", "--help"}:
        return argv
    if argv[0] in {"--version", "-V"}:
        return ["version"]
    return ["scan"] + argv


def _target_from_args(args) -> str:
    raw = getattr(args, "url", None) or getattr(args, "positional_target", None)
    if not raw:
        raise ValueError("a target is required: pass -u/--url or a hostname")
    return parse_target(raw)


def _build_config(args, *, mode: str, target: str) -> Config:
    include_providers = _comma_list(getattr(args, "providers", None))
    exclude_providers = _comma_list(getattr(args, "exclude_providers", None))
    validate_provider_names(include_providers, exclude_providers)
    config = Config(
        target=target,
        mode=mode,
        config_file=getattr(args, "config", DEFAULT_CONFIG_FILE),
        keys=load_keys(getattr(args, "config", DEFAULT_CONFIG_FILE)),
        timeout=getattr(args, "timeout", 10.0),
        dns_timeout=getattr(args, "dns_timeout", 3.0),
        retries=getattr(args, "retries", 2),
        concurrency=getattr(args, "concurrency", 5),
        rate_limit=getattr(args, "rate_limit", 2.0),
        max_candidates=getattr(args, "max_candidates", 500),
        max_hostnames=getattr(args, "max_hostnames", 200),
        cache_dir=getattr(args, "cache_dir", DEFAULT_CACHE_DIR),
        cache_ttl=getattr(args, "cache_ttl", 3600),
        use_cache=not getattr(args, "no_cache", False),
        results_dir=getattr(args, "results_dir", default_results_dir()),
        quiet=getattr(args, "quiet", False),
        verbose=getattr(args, "verbose", False),
        json_stdout=getattr(args, "json_stdout", False),
        make_report=bool(getattr(args, "report", False)),
        include_providers=include_providers,
        exclude_providers=exclude_providers,
        cdn_ranges_file=getattr(args, "cdn_ranges", "") or "",
        cdn_asn_lookup=bool(getattr(args, "cdn_asn", False)),
        wafw00f=bool(getattr(args, "wafw00f", False)),
        favicon=not bool(getattr(args, "no_favicon", False)),
        sni_check=not bool(getattr(args, "no_sni_check", False)),
        subdomain_discovery=not bool(getattr(args, "no_subdomains", False)),
        split_dns_discovery=not bool(getattr(args, "no_splitdns", False)),
        txt_leak_discovery=not bool(getattr(args, "no_txtleak", False)),
        subdomain_wordlist=getattr(args, "subdomain_wordlist", "") or "",
        email_file=getattr(args, "email_file", "") or "",
        email_max_ips=getattr(args, "email_max_ips", 100),
        ct_dataset_file=getattr(args, "ct_dataset", "") or "",
        ct_dataset_urls=list(getattr(args, "ct_dataset_url", []) or []),
        ct_dataset_cache_ttl=getattr(args, "ct_dataset_cache_ttl", 86400),
        ct_dataset_max_bytes=getattr(args, "ct_dataset_max_bytes", 1_500_000_000),
    )
    scope = ScopeConfig(
        authorized=bool(getattr(args, "authorized", False)) and mode == "active",
        allow_ips=parse_allow_ips(getattr(args, "allow_ip", []) or []),
        allow_cidrs=list(getattr(args, "allow_cidr", []) or []),
        allow_all_candidates=bool(getattr(args, "allow_all_candidates", False)),
        allow_private=bool(getattr(args, "allow_private", False)),
    )
    for raw_hostname in getattr(args, "validate_hostname", []) or []:
        hostname = normalize_hostname(raw_hostname)
        if hostname != target and not is_subdomain(hostname, target):
            raise ValueError(f"validation hostname {hostname} is outside the target scope")
        scope.validation_hostnames.add(hostname)
    config.scope = scope
    config.validate()
    return config


def _make_http(config: Config) -> HttpClient:
    cache = None
    if config.use_cache and config.cache_ttl > 0:
        from .cache import ResponseCache

        cache = ResponseCache(config.cache_dir, ttl=config.cache_ttl, enabled=True)
    return HttpClient(
        timeout=config.timeout,
        retries=config.retries,
        rate_limit=config.rate_limit,
        cache=cache,
    )


def _progress(args):
    disabled = bool(
        getattr(args, "quiet", False) or getattr(args, "no_progress", False)
    )

    def report(message: str) -> None:
        # Progress is a human-facing status stream, not a finding.  It goes to
        # stderr so --json stdout remains machine-readable.  --quiet and
        # --no-progress suppress it; --verbose still adds extra diagnostics.
        if not disabled:
            print(f"[originip] {message}", file=sys.stderr, flush=True)

    return report


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-") or "target"


def _positive_classes(candidate: dict) -> list[str]:
    classes = [
        str(item)
        for item in candidate.get("evidence_classes") or []
        if EVIDENCE_WEIGHTS.get(str(item), 0) > 0
    ]
    # Highest-weight, then alphabetical, so the short summary is stable.
    return sorted(classes, key=lambda item: (-EVIDENCE_WEIGHTS.get(item, 0), item))


def _cdn_edge(candidate: dict) -> bool:
    if str(candidate.get("state")) == CandidateState.NOT_SUPPORTED.value:
        return True
    cdn = candidate.get("cdn") or {}
    verdict = str(cdn.get("verdict") or "")
    confidence = str(cdn.get("confidence") or "")
    return verdict in {"range", "ptr", "headers"} and confidence in {"high", "medium"}


def _confidence_level(candidate: dict) -> str:
    score = (candidate.get("confidence") or {}).get("score")
    classes = _positive_classes(candidate)
    if not classes:
        return "NONE"
    if score is None:
        # One evidence class is not enough for the documented score.
        return "SINGLE"
    value = int(score)
    if value >= 65:
        return "HIGH"
    if value >= 35:
        return "MEDIUM"
    return "LOW"


def _evidence_summary(candidate: dict) -> str:
    classes = _positive_classes(candidate)
    if not classes:
        return "no positive evidence"
    if len(classes) == 1:
        return f"1 signal: {classes[0]} (needs corroboration)"
    shown = ", ".join(classes[:5])
    if len(classes) > 5:
        shown += ", ..."
    text = f"{len(classes)} signals: {shown}"
    if str(candidate.get("state")) == CandidateState.VALIDATED.value:
        text += "; active checks passed"
    return text


def _display_rows(run: dict) -> tuple[list[dict], int]:
    rows: list[dict] = []
    hidden = 0
    for candidate in run.get("candidates") or []:
        if not is_global_ip(str(candidate.get("ip") or "")):
            hidden += 1
            continue
        if _cdn_edge(candidate):
            hidden += 1
            continue
        if not _positive_classes(candidate):
            hidden += 1
            continue
        rows.append(candidate)

    def sort_key(candidate: dict):
        score = (candidate.get("confidence") or {}).get("score")
        score_value = -1 if score is None else int(score)
        classes = _positive_classes(candidate)
        state_rank = {
            CandidateState.VALIDATED.value: 4,
            CandidateState.CORRELATED.value: 3,
            CandidateState.DISCOVERED.value: 2,
            CandidateState.INCONCLUSIVE.value: 1,
            CandidateState.NOT_SUPPORTED.value: 0,
        }.get(str(candidate.get("state")), 0)
        address = ipaddress.ip_address(str(candidate.get("ip")))
        return (
            -score_value,
            -len(classes),
            -state_rank,
            address.version,
            int(address),
        )

    return sorted(rows, key=sort_key), hidden


def _providers_usable(run: dict) -> bool:
    providers = (run.get("discovery") or {}).get("providers") or []
    for provider in providers:
        if provider.get("skipped"):
            continue
        if provider.get("observations", 0) or provider.get("hostnames", 0):
            return True
    return False


def _print_provider_diagnostics(run: dict, *, stream) -> None:
    providers = (run.get("discovery") or {}).get("providers") or []
    print("Provider diagnostics:", file=stream)
    for provider in providers:
        name = str(provider.get("provider") or "?")
        if provider.get("skipped"):
            status = f"skipped ({provider.get('skip_reason') or 'unavailable'})"
        else:
            status = (
                f"{provider.get('observations', 0)} observation(s), "
                f"{provider.get('hostnames', 0)} hostname(s), "
                f"{provider.get('duration_ms', 0)} ms"
            )
        print(f"  {name:16} {status}", file=stream)
        for warning in provider.get("warnings") or []:
            print(f"    warning: {warning}", file=stream)
        for error in provider.get("errors") or []:
            print(f"    error: {error}", file=stream)


def _print_candidate_details(run: dict, *, stream) -> None:
    rows, _ = _display_rows(run)
    if not rows:
        return
    print("", file=stream)
    print("Candidate evidence:", file=stream)
    for candidate in rows:
        print(
            f"  {candidate.get('ip')}  {_confidence_level(candidate)}  "
            f"{candidate.get('state')}",
            file=stream,
        )
        for observation in candidate.get("observations") or []:
            print(
                f"    - [{observation.get('evidence_class')}] "
                f"{observation.get('source')}: {observation.get('detail')}",
                file=stream,
            )
        for check in candidate.get("validations") or []:
            print(
                f"    - validation {check.get('name')}: {check.get('status')} "
                f"({check.get('detail')})",
                file=stream,
            )


def _emit(run: dict, args, written: list[Path]) -> None:
    verbose = bool(getattr(args, "verbose", False))
    quiet = bool(getattr(args, "quiet", False))
    if getattr(args, "json_stdout", False):
        print(json.dumps(run, indent=2, ensure_ascii=False))
        if verbose and not quiet:
            _print_provider_diagnostics(run, stream=sys.stderr)
            for error in run.get("errors") or []:
                print(f"[error] {error}", file=sys.stderr)
        return
    if quiet:
        return
    print_run_summary(run, written, stream=sys.stdout, verbose=verbose)
    if verbose:
        _print_provider_diagnostics(run, stream=sys.stderr)
        _print_candidate_details(run, stream=sys.stdout)


def print_run_summary(
    run: dict,
    written: list[Path],
    *,
    stream=sys.stdout,
    verbose: bool = False,
) -> None:
    """Print the concise default view: candidates, confidence and evidence.

    Diagnostics, state counts, artifact paths and per-provider errors are
    intentionally hidden unless ``verbose`` is true.  The full record is still
    written to disk and available with ``--json`` or ``--output-file``.
    """

    rows, hidden = _display_rows(run)
    target = run.get("target") or "unknown"
    print(f"OriginIP {__version__} — potential origin candidates", file=stream)
    print(f"Target: {target}", file=stream)
    print(f"Mode: {run.get('mode') or 'unknown'}", file=stream)
    print("", file=stream)

    if rows:
        print(
            f"{'IP ADDRESS':42} {'CONFIDENCE':10} EVIDENCE",
            file=stream,
        )
        print("-" * min(100, 42 + 1 + 10 + 1 + 46), file=stream)
        for candidate in rows:
            print(
                f"{str(candidate.get('ip')):42} "
                f"{_confidence_level(candidate):10} "
                f"{_evidence_summary(candidate)}",
                file=stream,
            )
        print("", file=stream)
        print(f"{len(rows)} potential candidate(s) shown.", file=stream)
        if hidden:
            print(
                f"{hidden} candidate(s) hidden as CDN/WAF edge or unsupported.",
                file=stream,
            )
        print(
            "Confidence is a heuristic evidence level, not a probability. "
            "A discovered address is not necessarily an origin.",
            file=stream,
        )
    elif _providers_usable(run):
        print("No potential origin candidates found.", file=stream)
        if hidden:
            print(
                f"{hidden} candidate(s) were discovered but excluded as "
                "CDN/WAF edge or unsupported.",
                file=stream,
            )
        else:
            print(
                "Discovery completed, but no provider returned a candidate "
                "with positive evidence.",
                file=stream,
            )
        print(
            "An empty result does not prove that no origin exposure exists.",
            file=stream,
        )
    else:
        print("Assessment incomplete: no provider produced usable evidence.", file=stream)
        print(
            "Check API keys, network access and provider selection; run with "
            "--verbose for diagnostics.",
            file=stream,
        )

    if written and not verbose:
        print("", file=stream)
        print("Saved:", file=stream)
        for path in written:
            print(f"  {path}", file=stream)

    if verbose:
        state_counts = dict((run.get("summary") or {}).get("state_counts") or {})
        if not state_counts:
            state_counts = {state.value: 0 for state in CandidateState}
            for item in run.get("candidates") or []:
                key = str(item.get("state") or CandidateState.INCONCLUSIVE.value)
                state_counts[key] = state_counts.get(key, 0) + 1
        print("", file=stream)
        print(
            "States: "
            + ", ".join(
                f"{state.value}={state_counts.get(state.value, 0)}"
                for state in CandidateState
            ),
            file=stream,
        )
        if written:
            print("Artifacts:", file=stream)
            for path in written:
                print(f"  {path}", file=stream)
        for warning in run.get("warnings") or []:
            print(f"[warning] {warning}", file=sys.stderr)
        for error in run.get("errors") or []:
            print(f"[error] {error}", file=sys.stderr)


def _classify_all(config: Config, candidates: list[Candidate], waf_detected: bool) -> None:
    from .confidence import assess_candidate

    for candidate in candidates:
        assess_candidate(
            candidate,
            validation_performed=validation_was_performed(candidate),
            waf_detected=waf_detected,
        )


def _acquire_baseline(http: HttpClient, target: str, progress) -> tuple[str, str]:
    response = http.get(f"https://{target}/", allow_redirects=True)
    if response.ok and response.text:
        return response.text, ""
    fallback = http.get(f"http://{target}/", allow_redirects=True)
    if fallback.ok and fallback.text:
        return fallback.text, ""
    message = response.error or fallback.error or f"HTTP {response.status}/{fallback.status}"
    progress(f"baseline fetch failed: {message}")
    return "", message


def command_scan(args, *, mode: str) -> int:
    if getattr(args, "passive", False):
        mode = "passive"
    if mode == "active" and not bool(getattr(args, "authorized", False)):
        # Discovery is safe to run by default; any target or candidate
        # connection requires the explicit authorization/scope opt-in.
        mode = "passive"
    target = _target_from_args(args)
    config = _build_config(args, mode=mode, target=target)
    progress = _progress(args)
    progress(f"Starting {mode} discovery for {target}")
    http = _make_http(config)
    engine = None
    try:
        waf = WafResult()
        if mode == "active" and not getattr(args, "no_waf", False):
            progress("Checking target for WAF/CDN headers")
            waf = detect_waf(
                http,
                target,
                enabled=True,
                run_wafw00f=config.wafw00f,
                timeout=config.timeout,
            )
            if waf.detected:
                progress(f"WAF/CDN detected: {waf.product}")
        elif mode == "passive":
            waf = WafResult(errors=["passive mode performs no target HTTP requests"])
        else:
            waf = WafResult(errors=["WAF/CDN detection disabled"])

        engine = DiscoveryEngine(config, http=http, progress=progress)
        discovery = engine.run()
        progress(
            f"Discovery finished: {len(discovery.candidates)} candidate(s), "
            f"{discovery.observation_count} observation(s), "
            f"{discovery.duration_ms / 1000:.1f}s"
        )

        baseline_html = ""
        baseline_error = ""
        validation_reason = ""
        if config.scope.authorized and mode == "active":
            if (
                waf.baseline is not None
                and waf.baseline.status == 200
                and waf.baseline.text
            ):
                baseline_html = waf.baseline.text
            else:
                progress("Fetching target baseline page for content comparison")
                baseline_html, baseline_error = _acquire_baseline(http, target, progress)
                if baseline_error:
                    discovery.errors.append(f"baseline fetch failed: {baseline_error}")

        if config.scope.authorized and mode == "active":
            validator = Validator(
                config,
                resolver=engine.resolver,
                cdn_db=engine.cdn_db,
                baseline_html=baseline_html,
                progress=progress,
            )
            validation_summary = validator.validate(discovery.candidates)
        elif mode == "passive":
            validation_summary = ValidationSummary(
                considered=len(discovery.candidates),
                skipped=len(discovery.candidates),
            )
            validation_reason = "passive mode performs no candidate connections"
        else:
            validation_summary = ValidationSummary(
                considered=len(discovery.candidates),
                skipped=len(discovery.candidates),
            )
            validation_reason = (
                "active validation requires --authorized and an explicit allowlist; "
                "the run is discovery-only"
            )

        if validation_summary.performed:
            progress(
                f"Validation finished: {validation_summary.attempted} candidate(s) checked, "
                f"{validation_summary.check_passes} check pass(es), "
                f"{validation_summary.check_errors} error(s)"
            )
        _classify_all(config, discovery.candidates, waf.detected)
        validation_dict = validation_summary.to_public_dict()
        if not validation_summary.performed:
            validation_dict["reason"] = validation_reason or "not requested"

        record = build_run_record(
            config,
            discovery,
            waf=waf,
            validation_summary=validation_dict,
        )
        run = record.to_dict()

        progress(f"Writing 2 JSON files to {config.results_dir}")
        directory = Path(config.results_dir)
        written = export_run(run, directory)
        if config.make_report:
            written.append(write_report(run, directory / f"{_safe_name(target)}-report.md"))
        output_file = getattr(args, "output_file", "") or ""
        if output_file:
            destination = Path(output_file).expanduser()
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(
                json.dumps(run, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            written.append(destination)
        _emit(run, args, written)
        progress(f"Done: {len(written)} file(s) written")
        if config.verbose:
            for error in run.get("errors", []):
                print(f"[error] {error}", file=sys.stderr)
        return EXIT_OK
    finally:
        if engine is not None:
            engine.close()
        http.close()


def command_validate(args) -> int:
    run_data = load_run(args.run)
    target = str(run_data.get("target", ""))
    if not target:
        raise ValueError("run document has no target")
    config = _build_config(args, mode="active", target=target)
    if not config.scope.authorized:
        raise ScopeError("validate requires --authorized")
    progress = _progress(args)
    progress(f"Starting validation for {target}")
    http = _make_http(config)
    try:
        progress("Fetching target baseline page for content comparison")
        baseline_html, baseline_error = _acquire_baseline(http, target, progress)
        candidates = candidates_from_run(run_data)
        resolver = None
        from .dnsutil import DnsPythonResolver

        resolver = DnsPythonResolver(
            timeout=config.dns_timeout, lifetime=max(config.dns_timeout * 2, 5)
        )
        validator = Validator(
            config,
            resolver=resolver,
            cdn_db=CdnDatabase(extra_file=config.cdn_ranges_file or None),
            baseline_html=baseline_html,
            progress=progress,
        )
        validation_summary = validator.validate(candidates)
        progress(
            f"Validation finished: {validation_summary.attempted} candidate(s) checked, "
            f"{validation_summary.check_passes} check pass(es), "
            f"{validation_summary.check_errors} error(s)"
        )
        waf_detected = bool((run_data.get("waf") or {}).get("detected", False))
        _classify_all(config, candidates, waf_detected)

        run_data["parent_run_id"] = run_data.get("run_id", "")
        run_data["run_id"] = make_run_id()
        run_data["finished_at"] = _now()
        run_data["candidates"] = [candidate.to_dict() for candidate in sort_candidates(candidates)]
        validation_dict = validation_summary.to_public_dict()
        if baseline_error:
            validation_dict.setdefault("errors", []).append(
                f"baseline fetch failed: {baseline_error}"
            )
        run_data["validation"] = validation_dict
        configuration = dict(run_data.get("configuration") or {})
        configuration.update(config.public_dict())
        configuration["target"] = target
        run_data["configuration"] = configuration
        run_data["summary"] = _summary(run_data)
        run_data["tool"] = {
            "name": "OriginIP",
            "version": __version__,
            "url": "https://github.com/maldevo/originip",
            "schema_version": SCHEMA_VERSION,
        }
        if baseline_error:
            run_data.setdefault("warnings", []).append(
                f"baseline fetch failed: {baseline_error}"
            )

        progress(f"Writing 2 JSON files to {config.results_dir}")
        directory = Path(config.results_dir)
        written = export_run(run_data, directory)
        if config.make_report:
            written.append(write_report(run_data, directory / f"{_safe_name(target)}-report.md"))
        output_file = getattr(args, "output_file", "") or ""
        if output_file:
            destination = Path(output_file).expanduser()
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(
                json.dumps(run_data, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            written.append(destination)
        _emit(run_data, args, written)
        progress(f"Done: {len(written)} file(s) written")
        return EXIT_OK
    finally:
        http.close()


def command_export(args) -> int:
    run_data = load_run(args.run)
    directory = Path(args.out) if args.out else Path(args.run).resolve().parent
    written = export_run(run_data, directory)
    if getattr(args, "json_stdout", False):
        print(json.dumps({"written": [str(path) for path in written]}, indent=2))
    elif not getattr(args, "quiet", False):
        for path in written:
            print(path)
    return EXIT_OK


def command_report(args) -> int:
    run_data = load_run(args.run)
    if args.out:
        destination = Path(args.out)
    else:
        destination = Path(args.run).with_name(Path(args.run).stem + "-report.md")
    write_report(run_data, destination)
    if getattr(args, "json_stdout", False):
        print(json.dumps({"written": str(destination), "run_id": run_data.get("run_id")}, indent=2))
    elif not getattr(args, "quiet", False):
        print(destination)
    return EXIT_OK


def command_show(args) -> int:
    run_data = load_run(args.run)
    ip = normalize_ip(args.ip)
    if ip is None:
        raise ValueError(f"invalid IP address: {args.ip!r}")
    candidate = None
    for item in run_data.get("candidates", []):
        if normalize_ip(item.get("ip")) == ip:
            candidate = item
            break
    if candidate is None:
        print(f"candidate {ip} not found in run {run_data.get('run_id')}", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "json_stdout", False):
        print(json.dumps(candidate, indent=2, ensure_ascii=False))
        return EXIT_OK
    confidence = candidate.get("confidence") or {}
    cdn = candidate.get("cdn") or {}
    print(f"IP: {candidate.get('ip')}")
    print(f"State: {candidate.get('state')}")
    print(
        f"Confidence: {confidence.get('label') or 'not reported'} "
        f"({confidence.get('score') if confidence.get('score') is not None else '—'}/100)"
    )
    print(f"Currently public resolution: {candidate.get('currently_resolves', False)}")
    print(f"CDN/WAF signal: {cdn.get('verdict', 'not assessed')} / {cdn.get('provider', '')}")
    print(f"Hostnames: {', '.join(candidate.get('hostnames') or []) or 'none'}")
    print(f"Evidence classes: {', '.join(candidate.get('evidence_classes') or []) or 'none'}")
    print("Evidence:")
    for observation in candidate.get("observations") or []:
        print(
            f"  - [{observation.get('evidence_class')}] {observation.get('source')} "
            f"{observation.get('observed_at')}: {observation.get('detail')} "
            f"({observation.get('reference') or 'no reference'})"
        )
    print("Validation:")
    if not candidate.get("validations"):
        print("  - none")
    for check in candidate.get("validations") or []:
        print(f"  - {check.get('name')}: {check.get('status')} — {check.get('detail')}")
        if check.get("limitation"):
            print(f"    limitation: {check.get('limitation')}")
    print("Confidence explanation:")
    for explanation in confidence.get("explanation") or []:
        print(f"  - {explanation}")
    for note in candidate.get("notes") or []:
        print(f"Note: {note}")
    return EXIT_OK


def command_compare(args) -> int:
    older = load_run(args.older)
    newer = load_run(args.newer)
    comparison = compare_runs(older, newer)
    if getattr(args, "json_stdout", False):
        print(json.dumps(comparison, indent=2, ensure_ascii=False))
        return EXIT_OK
    counts = comparison["counts"]
    print(f"Older: {comparison['older_run_id']} ({counts['older']} candidates)")
    print(f"Newer: {comparison['newer_run_id']} ({counts['newer']} candidates)")
    print(f"New candidates: {', '.join(comparison['new_candidates']) or 'none'}")
    print(f"Candidates absent from newer run: {', '.join(comparison['removed_candidates']) or 'none'}")
    for change in comparison["state_changes"]:
        print(f"State change: {change['ip']} {change['old_state']} -> {change['new_state']}")
    print(comparison["interpretation"])
    return EXIT_OK


def command_providers(args) -> int:
    keys = load_keys(getattr(args, "config", DEFAULT_CONFIG_FILE))
    config = Config(target="example.com", keys=keys)
    infos = [provider.info(config) for provider in all_providers()]
    if getattr(args, "json_stdout", False):
        print(json.dumps({"providers": infos}, indent=2))
        return EXIT_OK
    print(f"OriginIP providers ({len(infos)} registered)")
    print("")
    print(f"{'NAME':16} {'KEY':13} {'STATUS':12} {'DEFAULT':8} WHAT IT COLLECTS")
    print("-" * 100)
    for info in infos:
        key = info["requires_key"] or "none"
        status = "ready" if info["available"] else "unavailable"
        default = "yes" if info["enabled_by_default"] else "opt-in"
        description = str(info.get("description") or "").strip()
        print(f"{info['name']:16} {key:13} {status:12} {default:8} {description}")
        if info["unavailable_reason"]:
            print(f"{'':16} reason: {info['unavailable_reason']}")
    print("")
    print("How to choose providers:")
    print("  --providers dns,crtsh,spf     run only these providers")
    print("  --providers all               run every provider")
    print("  --providers default           automatic selection (normal behavior)")
    print("  --exclude-providers shodan    remove one provider from the selection")
    return EXIT_OK


def command_version(_args) -> int:
    print(f"OriginIP {__version__} (schema {SCHEMA_VERSION})")
    print(f"Python {sys.version.split()[0]}")
    return EXIT_OK


def _now() -> str:
    from .models import utc_now

    return utc_now()


def _summary(run: dict) -> dict:
    candidates = run.get("candidates") or []
    states = {state.value: 0 for state in CandidateState}
    for candidate in candidates:
        state = str(candidate.get("state", CandidateState.INCONCLUSIVE.value))
        states[state] = states.get(state, 0) + 1
    return {
        "candidate_count": len(candidates),
        "unique_candidate_count": len({str(candidate.get("ip")) for candidate in candidates}),
        "state_counts": states,
        "error_count": len(run.get("errors") or []),
        "warning_count": len(run.get("warnings") or []),
    }


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not raw:
        parser.print_help()
        return EXIT_OK
    normalized = normalize_argv(raw)
    if normalized and normalized[0] == "--version":
        return command_version(None)
    try:
        args = parser.parse_args(normalized)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_USAGE
        return code

    if getattr(args, "version", False):
        return command_version(args)
    command = getattr(args, "command", None)
    if not command:
        parser.print_help()
        return EXIT_USAGE
    try:
        if command == "scan":
            return command_scan(args, mode="active")
        if command == "passive":
            return command_scan(args, mode="passive")
        if command == "validate":
            return command_validate(args)
        if command == "export":
            return command_export(args)
        if command == "report":
            return command_report(args)
        if command == "show":
            return command_show(args)
        if command == "compare":
            return command_compare(args)
        if command == "providers":
            return command_providers(args)
        if command == "version":
            return command_version(args)
        parser.print_help()
        return EXIT_USAGE
    except ScopeError as exc:
        print(f"[scope] {exc}", file=sys.stderr)
        return EXIT_SCOPE
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("[!] interrupted", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"[error] {type(exc).__name__}: {exc}", file=sys.stderr)
        if getattr(args, "verbose", False):
            traceback.print_exc()
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
