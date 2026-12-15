"""Versioned, reproducible run records."""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION, TOOL_NAME, TOOL_URL, __version__
from .config import Config
from .engine import DiscoveryResult
from .models import Candidate, CandidateState, sort_candidates
from .waf import WafResult

REQUIRED_RUN_KEYS = (
    "schema_version",
    "run_id",
    "tool",
    "target",
    "configuration",
    "discovery",
    "validation",
    "candidates",
    "errors",
    "warnings",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class RunRecord:
    run_id: str
    target: str
    mode: str
    configuration: dict[str, Any]
    discovery: dict[str, Any]
    validation: dict[str, Any]
    candidates: list[dict[str, Any]]
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    waf: dict[str, Any] = field(default_factory=dict)
    started_at: str = ""
    finished_at: str = ""
    parent_run_id: str = ""
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        states = {state.value: 0 for state in CandidateState}
        for candidate in self.candidates:
            state = str(candidate.get("state", CandidateState.INCONCLUSIVE.value))
            states[state] = states.get(state, 0) + 1
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "parent_run_id": self.parent_run_id,
            "tool": {
                "name": TOOL_NAME,
                "version": __version__,
                "url": TOOL_URL,
                "schema_version": SCHEMA_VERSION,
            },
            "environment": {
                "python": sys.version.split()[0],
                "platform": platform.platform(),
            },
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "configuration": self.configuration,
            "waf": self.waf,
            "discovery": self.discovery,
            "validation": self.validation,
            "summary": {
                "candidate_count": len(self.candidates),
                "unique_candidate_count": len({str(c.get("ip")) for c in self.candidates}),
                "state_counts": states,
                "error_count": len(self.errors),
                "warning_count": len(self.warnings),
            },
            "candidates": self.candidates,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


def build_run_record(
    config: Config,
    discovery: DiscoveryResult,
    *,
    waf: WafResult | None = None,
    validation_summary: dict[str, Any] | None = None,
    parent_run_id: str = "",
    extra_errors: list[str] | None = None,
    extra_warnings: list[str] | None = None,
) -> RunRecord:
    providers = [provider.to_public_dict() for provider in discovery.providers]
    stats = discovery.stats()
    stats["provider_durations_ms"] = {
        provider["provider"]: provider["duration_ms"] for provider in providers
    }
    stats["provider_total_duration_ms"] = sum(
        provider["duration_ms"] for provider in providers
    )
    stats["discovery_duration_ms"] = discovery.duration_ms
    stats["evidence_reference_count"] = sum(
        1
        for candidate in discovery.candidates
        for observation in candidate.observations
        if observation.reference
    )

    configuration = config.public_dict()
    configuration["target"] = config.target
    record = RunRecord(
        run_id=make_run_id(),
        target=config.target,
        mode=config.mode,
        configuration=configuration,
        discovery={
            "providers": providers,
            "stats": stats,
            "favicon_hashes": list(discovery.favicon_hashes),
            "hostnames_considered": list(discovery.hostnames),
            "cdn_range_snapshot": discovery.cdn_version,
            "started_at": discovery.started_at,
            "finished_at": discovery.finished_at,
            "duration_ms": discovery.duration_ms,
        },
        validation=validation_summary
        or {
            "performed": False,
            "reason": "validation was not requested",
        },
        candidates=[candidate.to_dict() for candidate in sort_candidates(discovery.candidates)],
        errors=list(discovery.errors) + list(extra_errors or []),
        warnings=list(discovery.warnings) + list(extra_warnings or []),
        waf=waf.to_dict() if waf is not None else {},
        started_at=discovery.started_at or _utc_now(),
        finished_at=discovery.finished_at or _utc_now(),
        parent_run_id=parent_run_id,
    )
    record.configuration["config_hash"] = _canonical_hash(
        {k: v for k, v in configuration.items() if k != "config_hash"}
    )
    return record


def make_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:8]}"


def write_run(record: RunRecord, path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(
        json.dumps(record.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(destination)
    return destination


def load_run(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    validate_run_document(data)
    return data


def validate_run_document(data: Any) -> None:
    if not isinstance(data, dict):
        raise ValueError("run file must contain a JSON object")
    missing = [key for key in REQUIRED_RUN_KEYS if key not in data]
    if missing:
        raise ValueError(f"run file is missing required keys: {', '.join(missing)}")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"unsupported schema_version {data.get('schema_version')!r}; "
            f"this build supports {SCHEMA_VERSION!r}"
        )
    if not isinstance(data.get("candidates"), list):
        raise ValueError("run file 'candidates' must be a list")
    if not isinstance(data.get("errors"), list):
        raise ValueError("run file 'errors' must be a list")
    if not isinstance(data.get("warnings"), list):
        raise ValueError("run file 'warnings' must be a list")


def candidates_from_run(data: dict[str, Any]) -> list[Candidate]:
    return [Candidate.from_dict(item) for item in data.get("candidates", [])]


def compare_runs(older: dict[str, Any], newer: dict[str, Any]) -> dict[str, Any]:
    """Compare two run documents.

    The result is descriptive.  A missing candidate in the newer run is not
    evidence that exposure disappeared: providers may have failed, rate
    limits may have been hit, or data may have aged out.
    """

    validate_run_document(older)
    validate_run_document(newer)
    old_candidates = {str(c.get("ip")): c for c in older.get("candidates", [])}
    new_candidates = {str(c.get("ip")): c for c in newer.get("candidates", [])}
    new_ips = sorted(set(new_candidates) - set(old_candidates))
    removed_ips = sorted(set(old_candidates) - set(new_candidates))
    changed_states = []
    for ip in sorted(set(old_candidates) & set(new_candidates)):
        old_state = old_candidates[ip].get("state")
        new_state = new_candidates[ip].get("state")
        if old_state != new_state:
            changed_states.append({"ip": ip, "old_state": old_state, "new_state": new_state})
    return {
        "older_run_id": older.get("run_id"),
        "newer_run_id": newer.get("run_id"),
        "older_finished_at": older.get("finished_at"),
        "newer_finished_at": newer.get("finished_at"),
        "new_candidates": new_ips,
        "removed_candidates": removed_ips,
        "state_changes": changed_states,
        "counts": {
            "older": len(old_candidates),
            "newer": len(new_candidates),
            "new": len(new_ips),
            "removed": len(removed_ips),
            "state_changes": len(changed_states),
        },
        "interpretation": (
            "Differences may reflect provider availability, rate limits, data aging "
            "or configuration changes. Absence of a candidate is not proof that no "
            "origin exposure exists."
        ),
    }
