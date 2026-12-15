"""JSON exports and the research report generator.

Every run writes exactly two JSON files per target:

* ``<target>-run.json`` — the complete evidence record (everything);
* ``<target>-candidates.json`` — a short, easy-to-read candidate list.

Everything in the report comes from the run record.  The generator does not
estimate success rates, invent statistics or imply that a missing candidate
proves the absence of origin exposure.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import CandidateState

_PROVIDER_LIMITATIONS = {
    "dns": "Current DNS only; returns edge addresses when a CDN/WAF is in front. No history.",
    "spf": "SPF describes mail senders, not web origins; networks are not expanded.",
    "crtsh": "Certificate logs show hostnames, not IP ownership; wildcard and shared certificates are common.",
    "favicon": "Favicon hashes are not unique; generic icons collide across unrelated sites.",
    "shodan": "Scan coverage is partial and historical; hostnames/ports may be stale or shared.",
    "viewdns": "Passive historical records can include parking, shared hosting and previous owners.",
    "securitytrails": "Historical records and subdomains may be stale; plan limits can hide data.",
    "virustotal": "Passive resolutions mix CDN edges, historical hosting and unrelated services.",
    "urlscan": "Only scans already submitted to URLScan; page IPs are usually CDN edges.",
    "alienvault": "Passive DNS is aggregated from third parties and may be stale or poisoned.",
    "dnshistory": "HTML scrape; the page can contain unrelated addresses.",
    "subdomain": "Dictionary hits describe naming, not ownership; a label may resolve to a shared host or a stale record.",
    "splitdns": "A non-CDN sibling is a hypothesis; the apex or mail host may serve a different application entirely.",
    "txtleak": "TXT records are often ownership tokens or stale automation; a literal address is not an origin claim.",
    "certspotter": "CT shows certificate names, not the addresses that served them; the shared resolver supplies the address association.",
    "chaos": "Subdomain inventories can be stale, shared or out of scope; addresses are resolved by the common DNS pipeline.",
    "fullhunt": "Asset inventory coverage is partial and historical; host/IP pairs can be stale or shared.",
    "zoomeye": "Scan coverage is partial and regionally biased; host/IP pairs can be stale or shared.",
    "greynoise": "Telemetry and rDNS matches do not prove that an address serves the target's web origin.",
    "email_header": "A mail relay address is not a web origin; only operator-supplied Received headers are read and never uploaded.",
    "ctdataset": "The dataset is a historical certificate observation; an address may have stopped serving the certificate or been reassigned.",
}

_STATE_DEFINITIONS = {
    CandidateState.DISCOVERED.value: "A source returned the address; no independent correlation or active check supports it yet.",
    CandidateState.CORRELATED.value: "At least two independent evidence groups associate the address with the target, but active validation did not run or did not pass.",
    CandidateState.VALIDATED.value: "The configured, authorized checks passed: matching content plus a matching certificate or reverse DNS. This is not proof of CDN/WAF bypass.",
    CandidateState.INCONCLUSIVE.value: "Available evidence is insufficient, or validation errored or was skipped.",
    CandidateState.NOT_SUPPORTED.value: "Strong CDN/WAF infrastructure evidence exists, or validation found no supporting evidence.",
}


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-") or "target"


def output_paths(target: str, output_dir: str | Path) -> tuple[Path, Path]:
    """Return ``(run_json, candidates_json)`` paths for one target."""

    directory = Path(output_dir)
    base = _safe_name(str(target or "target"))
    return directory / f"{base}-run.json", directory / f"{base}-candidates.json"


def build_candidates_document(run: dict[str, Any]) -> dict[str, Any]:
    """Return the short, human-friendly candidate document.

    It keeps one entry per candidate and drops the full observation log; the
    ``-run.json`` file still has every observation, reference and check.
    """

    candidates: list[dict[str, Any]] = []
    for candidate in run.get("candidates") or []:
        confidence = candidate.get("confidence") or {}
        cdn = candidate.get("cdn") or {}
        validations = [
            {
                "check": check.get("name", ""),
                "status": check.get("status", ""),
            }
            for check in candidate.get("validations") or []
        ]
        candidates.append(
            {
                "ip": candidate.get("ip", ""),
                "version": candidate.get("version"),
                "state": candidate.get("state", ""),
                "confidence_score": confidence.get("score"),
                "confidence_label": confidence.get("label"),
                "currently_resolves": bool(candidate.get("currently_resolves", False)),
                "cdn_verdict": cdn.get("verdict", ""),
                "cdn_provider": cdn.get("provider", ""),
                "hostnames": list(candidate.get("hostnames") or []),
                "sources": list(candidate.get("sources") or []),
                "evidence_classes": list(candidate.get("evidence_classes") or []),
                "observation_count": len(candidate.get("observations") or []),
                "validations": validations,
                "notes": list(candidate.get("notes") or []),
            }
        )

    return {
        "document": "candidates",
        "schema_version": run.get("schema_version", ""),
        "target": run.get("target", ""),
        "run_id": run.get("run_id", ""),
        "started_at": run.get("started_at", ""),
        "finished_at": run.get("finished_at", ""),
        "mode": run.get("mode", ""),
        "summary": run.get("summary") or {},
        "candidates": candidates,
    }


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def export_run(run: dict[str, Any], output_dir: str | Path) -> list[Path]:
    """Write the two JSON outputs for a target and return their paths."""

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    run_path, candidates_path = output_paths(str(run.get("target", "")), directory)
    _write_json(run_path, run)
    _write_json(candidates_path, build_candidates_document(run))
    return [run_path, candidates_path]


def _md(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\n", " ")


def generate_report(run: dict[str, Any]) -> str:
    """Render a Markdown research report from a run document."""

    target = str(run.get("target", "unknown"))
    summary = run.get("summary") or {}
    states = summary.get("state_counts") or {}
    candidates = run.get("candidates") or []
    discovery = run.get("discovery") or {}
    stats = discovery.get("stats") or {}
    providers = discovery.get("providers") or []
    validation = run.get("validation") or {}
    configuration = run.get("configuration") or {}
    scope = configuration.get("scope") or {}

    lines: list[str] = []
    lines.append(f"# Origin Exposure Assessment — {target}")
    lines.append("")
    lines.append(
        "> This report is generated from measured observations. It does not claim "
        "that every origin address was found, that any address is definitely the "
        "origin, or that a CDN/WAF bypass is possible. Read the limitations before "
        "acting on any result."
    )
    lines.append("")

    lines.append("## 1. Run metadata")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|---|---|")
    for label, value in [
        ("Run ID", run.get("run_id", "")),
        ("Parent run ID", run.get("parent_run_id", "") or "—"),
        ("Schema version", run.get("schema_version", "")),
        ("Tool version", (run.get("tool") or {}).get("version", "")),
        ("Target", target),
        ("Mode", run.get("mode", "")),
        ("Started (UTC)", run.get("started_at", "")),
        ("Finished (UTC)", run.get("finished_at", "")),
        ("Config hash", configuration.get("config_hash", "")),
    ]:
        lines.append(f"| {label} | {_md(value)} |")
    lines.append("")

    lines.append("## 2. Scope and authorization")
    lines.append("")
    lines.append(f"- Authorized active validation: **{bool(scope.get('authorized'))}**")
    lines.append(f"- Allow-all candidates: **{bool(scope.get('allow_all_candidates'))}**")
    lines.append(f"- Allowlisted addresses: {_md(', '.join(scope.get('allow_ips') or []) or 'none')}")
    lines.append(f"- Allowlisted networks: {_md(', '.join(scope.get('allow_cidrs') or []) or 'none')}")
    lines.append(f"- Additional validation hostnames: {_md(', '.join(scope.get('validation_hostnames') or []) or 'none')}")
    lines.append(f"- Passive-only mode: **{run.get('mode') == 'passive'}**")
    lines.append("")

    lines.append("## 3. Summary of observations")
    lines.append("")
    lines.append(f"- Unique candidate addresses: **{summary.get('unique_candidate_count', len(candidates))}**")
    lines.append(f"- Observations retained: **{stats.get('observation_count', 0)}**")
    lines.append(f"- Duplicate observations collapsed: **{stats.get('duplicate_observation_count', 0)}**")
    lines.append(f"- Hostnames considered: **{stats.get('hostname_count', 0)}**")
    lines.append(f"- Providers run: **{stats.get('provider_count', 0)}** "
                 f"(skipped: {stats.get('providers_skipped', 0)})")
    lines.append(f"- Discovery runtime: **{stats.get('discovery_duration_ms', 0)} ms**")
    lines.append(f"- Validation runtime: **{validation.get('duration_ms', 0)} ms**")
    lines.append(f"- Provider errors: **{stats.get('provider_error_count', 0)}**; "
                 f"provider warnings: **{stats.get('provider_warning_count', 0)}**")
    lines.append("")
    lines.append("### Classification")
    lines.append("")
    lines.append("| State | Count | Meaning |")
    lines.append("|---|---:|---|")
    for state in CandidateState:
        label = state.value
        lines.append(
            f"| {label} | {int(states.get(label, 0))} | {_STATE_DEFINITIONS.get(label, '')} |"
        )
    lines.append("")
    if validation:
        lines.append("### Validation counters")
        lines.append("")
        lines.append(
            f"- Candidates considered: **{validation.get('candidates_considered', 0)}**; "
            f"attempted: **{validation.get('candidates_attempted', 0)}**; "
            f"skipped: **{validation.get('candidates_skipped', 0)}**"
        )
        lines.append(
            f"- Checks passed/failed/errored/info/skipped: "
            f"**{validation.get('checks_passed', 0)}** / "
            f"**{validation.get('checks_failed', 0)}** / "
            f"**{validation.get('checks_errored', 0)}** / "
            f"**{validation.get('checks_info', 0)}** / "
            f"**{validation.get('checks_skipped', 0)}**"
        )
        if not validation.get("performed", False):
            lines.append(f"- Validation not performed: {_md(validation.get('reason', 'no reason recorded'))}")
        lines.append("")

    if run.get("waf"):
        waf = run["waf"]
        lines.append("### WAF/CDN detection")
        lines.append("")
        if waf.get("detected"):
            lines.append(
                f"- Detected **{_md(waf.get('product', 'unknown'))}** via {_md(waf.get('method', ''))}."
            )
            for evidence in waf.get("evidence") or []:
                lines.append(f"  - {_md(evidence)}")
        else:
            lines.append("- No WAF/CDN detected by the enabled methods. Absence of detection is not proof that none exists.")
        for error in waf.get("errors") or []:
            lines.append(f"- Detection note: {_md(error)}")
        lines.append("")

    lines.append("## 4. Methodology")
    lines.append("")
    lines.append(
        "1. **Scope definition.** The target hostname and authorization scope were "
        "fixed before collection. No IP-range scanning is performed."
    )
    lines.append(
        "2. **Passive discovery.** Optional providers returned hostnames and/or "
        "timestamped address observations. Each observation records its source, "
        "evidence class, target hostname and reference."
    )
    lines.append(
        "3. **Correlation.** Observations were deduplicated by normalized address. "
        "Evidence classes — not vendor count — drive correlation, so multiple "
        "passive-DNS vendors cannot manufacture confidence."
    )
    lines.append(
        "4. **Infrastructure check.** Curated CDN/WAF ranges, PTR suffixes, optional "
        "ASN lookups and response headers were checked. Strong infrastructure "
        "evidence prevents a `VALIDATED` state."
    )
    if run.get("mode") != "passive":
        lines.append(
            "5. **Authorized validation.** Only allowlisted candidates were contacted, "
            "using only the hostname already associated with each candidate. Checks "
            "covered reverse DNS, the presented TLS certificate, an observation-only "
            "comparison of the certificate presented with and without SNI, and "
            "page-content comparison against the target baseline. Failures and errors "
            "were kept."
        )
    else:
        lines.append(
            "5. **Passive-only mode.** No candidate address was contacted; no HTTP or "
            "TLS validation was attempted."
        )
    lines.append("")
    lines.append(
        "The numeric confidence score, where present, is a documented heuristic "
        "over evidence classes (see `docs/research-methodology.md`). It is not a "
        "probability and has not been statistically calibrated."
    )
    lines.append("")

    lines.append("## 5. Sources and collection limitations")
    lines.append("")
    lines.append("| Provider | Status | Observations | Hostnames | Errors | Warnings | Limitation |")
    lines.append("|---|---|---:|---:|---:|---:|---|")
    for provider in providers:
        name = str(provider.get("provider", ""))
        status = "skipped" if provider.get("skipped") else "ran"
        if provider.get("skipped") and provider.get("skip_reason"):
            status += f" ({provider['skip_reason']})"
        lines.append(
            f"| {_md(name)} | {_md(status)} | {provider.get('observations', 0)} | "
            f"{provider.get('hostnames', 0)} | {len(provider.get('errors') or [])} | "
            f"{len(provider.get('warnings') or [])} | "
            f"{_md(_PROVIDER_LIMITATIONS.get(name, 'Provider-specific limitations are not documented.'))} |"
        )
    lines.append("")

    lines.append("## 6. Candidate observations")
    lines.append("")
    if not candidates:
        lines.append("_No candidates were returned. This does not prove that no origin exposure exists._")
        lines.append("")
    else:
        lines.append("| IP | State | Confidence | Evidence classes | Hostnames | CDN/WAF signal |")
        lines.append("|---|---|---|---|---|---|")
        for candidate in candidates:
            confidence = candidate.get("confidence") or {}
            cdn = candidate.get("cdn") or {}
            cdn_text = (
                f"{cdn.get('verdict', 'none')} / {cdn.get('provider', '')}"
                if cdn
                else "not assessed"
            )
            lines.append(
                f"| `{_md(candidate.get('ip', ''))}` | {candidate.get('state', '')} | "
                f"{confidence.get('label') or 'not reported'} "
                f"({confidence.get('score') if confidence.get('score') is not None else '—'}) | "
                f"{_md(', '.join(candidate.get('evidence_classes') or []))} | "
                f"{_md(', '.join(candidate.get('hostnames') or []))} | {_md(cdn_text)} |"
            )
        lines.append("")

        lines.append("### Per-candidate checks and evidence")
        lines.append("")
        for candidate in candidates:
            lines.append(f"#### `{candidate.get('ip', '')}` — {candidate.get('state', '')}")
            lines.append("")
            for observation in candidate.get("observations") or []:
                reference = observation.get("reference") or "no reference"
                lines.append(
                    f"- **{observation.get('evidence_class', '')}** via "
                    f"{observation.get('source', '')} at {observation.get('observed_at', '')}: "
                    f"{_md(observation.get('detail', ''))} "
                    f"([reference]({reference}))."
                    if str(reference).startswith("http")
                    else f"- **{observation.get('evidence_class', '')}** via "
                    f"{observation.get('source', '')} at {observation.get('observed_at', '')}: "
                    f"{_md(observation.get('detail', ''))} (reference: {_md(reference)})."
                )
            for check in candidate.get("validations") or []:
                lines.append(
                    f"- Check **{check.get('name', '')}**: {check.get('status', '')} — "
                    f"{_md(check.get('detail', ''))}"
                    + (f" _Limitation: {_md(check.get('limitation', ''))}_" if check.get("limitation") else "")
                )
            confidence = candidate.get("confidence") or {}
            for explanation in confidence.get("explanation") or []:
                lines.append(f"- Confidence note: {_md(explanation)}")
            for note in candidate.get("notes") or []:
                lines.append(f"- Note: {_md(note)}")
            lines.append("")

    lines.append("## 7. False-positive risks")
    lines.append("")
    lines.append(
        "- **Historical addresses.** An address may have belonged to a previous "
        "owner, a parking page, shared hosting or a CDN edge."
    )
    lines.append(
        "- **Shared certificates.** Wildcard and multi-tenant certificates can cover "
        "a hostname without the address serving it as an origin."
    )
    lines.append(
        "- **Catch-all virtual hosts.** A default page can return similar content "
        "for arbitrary Host headers, and a default certificate served without SNI "
        "is not evidence that the hostname is hosted there."
    )
    lines.append(
        "- **CDN edge addresses.** Current DNS results are usually edges. Strong "
        "infrastructure evidence is required before rejecting this hypothesis; "
        "unknown CDNs can evade detection."
    )
    lines.append(
        "- **Provider data quality.** Passive DNS, scan engines and HTML scrapes can "
        "be stale, incomplete or poisoned."
    )
    lines.append(
        "- **Dynamic content.** Localization, authentication, bot protection and "
        "randomized assets can cause both false positives and false negatives in "
        "content comparison."
    )
    lines.append("")

    lines.append("## 8. Confidence and interpretation limits")
    lines.append("")
    lines.append(
        "- `DISCOVERED` is not confirmation. It only means a source returned the address."
    )
    lines.append(
        "- `CORRELATED` requires two evidence groups, but those groups can still "
        "share upstream data. Correlation is not proof."
    )
    lines.append(
        "- `VALIDATED` means the configured checks passed for the authorized "
        "candidate. It does **not** demonstrate that a CDN/WAF can be bypassed for "
        "other clients, networks or hostnames."
    )
    lines.append(
        "- No numeric score is reported when fewer than two evidence groups support "
        "a candidate or when strong CDN evidence makes the question inapplicable."
    )
    lines.append(
        "- No conclusion should be drawn from a single run, and no absence of new "
        "candidates proves that exposure has been fixed."
    )
    lines.append("")

    lines.append("## 9. Reproducibility")
    lines.append("")
    lines.append(f"- Schema: `{run.get('schema_version', '')}` (see `docs/schema.md`)")
    lines.append(f"- Tool: {_md((run.get('tool') or {}).get('name', ''))} "
                 f"{(run.get('tool') or {}).get('version', '')}")
    lines.append(f"- Config hash: `{_md(configuration.get('config_hash', ''))}`")
    lines.append(f"- CDN range snapshot: `{_md(discovery.get('cdn_range_snapshot', 'unknown'))}`")
    lines.append(f"- Providers: {_md(', '.join(p.get('provider', '') for p in providers) or 'none')}")
    lines.append(
        f"- Caching: {configuration.get('cache_enabled', False)} "
        f"(TTL {configuration.get('cache_ttl_seconds', 0)}s); "
        f"rate limit {configuration.get('rate_limit_per_second', 0)} req/s"
    )
    lines.append(
        "- Re-run with the same target and configuration; compare run documents with "
        "`python OriginIP.py compare --older FILE --newer FILE`."
    )
    lines.append("")

    lines.append("## 10. Recommended defensive actions")
    lines.append("")
    lines.append(
        "1. **Restrict origin ingress to the CDN/WAF egress ranges** and keep those "
        "lists current. Treat the allowlist as configuration that is tested, not as "
        "a one-time setup step."
    )
    lines.append(
        "2. **Authenticate origin requests** (mTLS, signed headers or a shared secret "
        "validated at the edge) so that direct requests are rejected even if an "
        "address is discovered."
    )
    lines.append(
        "3. **Review DNS and historical records.** Remove stale A/AAAA records, "
        "unused subdomains and unnecessary public services; monitor certificate "
        "transparency for unexpected hostnames."
    )
    lines.append(
        "4. **Remove needless exposure.** Bind administrative and internal services "
        "to private networks or a VPN; do not publish origin-only services."
    )
    lines.append(
        "5. **Monitor direct-to-origin traffic.** Log requests that arrive without "
        "the expected CDN markers and alert on anomalous Host headers or scan-like "
        "behaviour."
    )
    lines.append(
        "6. **Separate certificates and hostnames** where practical, and review "
        "shared/wildcard certificate exposure."
    )
    lines.append(
        "7. **Test the controls.** From an authorized external location, verify that "
        "non-CDN traffic to the origin is refused, and re-test after infrastructure "
        "changes."
    )
    lines.append(
        "8. **Do not rely on origin-IP secrecy.** Address secrecy is not a security "
        "boundary; access control, authentication and monitoring are."
    )
    lines.append("")

    lines.append("## 11. Errors, warnings and missing evidence")
    lines.append("")
    errors = run.get("errors") or []
    warnings = run.get("warnings") or []
    if not errors and not warnings:
        lines.append("- No run-level errors or warnings were recorded.")
    for error in errors:
        lines.append(f"- **Error:** {_md(error)}")
    for warning in warnings:
        lines.append(f"- Warning: {_md(warning)}")
    lines.append("")

    lines.append("## 12. Responsible use")
    lines.append("")
    lines.append(
        "This assessment must only be run against assets you own or have explicit "
        "written authorization to test. Validation is restricted to allowlisted "
        "addresses and associated hostnames. The tool does not attempt to bypass "
        "access controls, exploit services or modify infrastructure."
    )
    lines.append("")
    return "\n".join(lines)


def write_report(run: dict[str, Any], path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(generate_report(run), encoding="utf-8")
    return destination
