"""Transparent candidate classification and heuristic confidence.

The score is a documented sum over *evidence classes*, not a probability.
Multiple vendors returning the same class contribute once.  A numeric score
is withheld when fewer than two independent groups support the candidate or
when strong CDN evidence makes an origin confidence meaningless.
"""

from __future__ import annotations

import ipaddress

from .models import (
    EVIDENCE_LABELS,
    EVIDENCE_SCORE_GROUPS,
    EVIDENCE_WEIGHTS,
    Candidate,
    CandidateState,
    EvidenceClass,
    evidence_family,
)

_STATE_RANK = {
    CandidateState.VALIDATED.value: 4,
    CandidateState.CORRELATED.value: 3,
    CandidateState.DISCOVERED.value: 2,
    CandidateState.INCONCLUSIVE.value: 1,
    CandidateState.NOT_SUPPORTED.value: 0,
}


def _positive_classes(candidate: Candidate) -> list[str]:
    return sorted(
        cls
        for cls in candidate.evidence_classes
        if EVIDENCE_WEIGHTS.get(cls, 0) > 0
    )


def _positive_groups(candidate: Candidate) -> set[str]:
    return {
        EVIDENCE_SCORE_GROUPS.get(cls, cls)
        for cls in _positive_classes(candidate)
    }


def compute_confidence(candidate: Candidate) -> tuple[int | None, str | None, list[str]]:
    """Return ``(score, label, explanation)``.

    The score is capped at 100.  It is intentionally withheld (``None``) when
    there is insufficient independent evidence, rather than presenting a
    false precision.
    """

    explanation: list[str] = []
    if candidate.cdn is not None and candidate.cdn.strong:
        return (
            None,
            None,
            [
                "Strong CDN/WAF infrastructure evidence means an origin "
                "confidence score is not applicable.",
                f"CDN evidence: {candidate.cdn.detail}",
            ],
        )

    classes = _positive_classes(candidate)
    groups = _positive_groups(candidate)
    if len(groups) < 2:
        return (
            None,
            None,
            [
                "Fewer than two independent evidence groups support this "
                "candidate; no confidence estimate is reported.",
                f"Evidence classes present: {', '.join(classes) if classes else 'none'}.",
            ],
        )

    # Score related classes once per group, at the highest weight in the
    # group.  Different groups (for example historical versus passive DNS)
    # remain independent because they represent different datasets.
    grouped: dict[str, list[str]] = {}
    for evidence_class in classes:
        group = EVIDENCE_SCORE_GROUPS.get(evidence_class, evidence_class)
        grouped.setdefault(group, []).append(evidence_class)

    score = 0
    for group, members in sorted(
        grouped.items(),
        key=lambda item: (-max(EVIDENCE_WEIGHTS.get(cls, 0) for cls in item[1]), item[0]),
    ):
        weight = max(EVIDENCE_WEIGHTS.get(cls, 0) for cls in members)
        score += weight
        if len(members) == 1:
            evidence_class = members[0]
            explanation.append(
                f"+{weight} {EVIDENCE_LABELS.get(evidence_class, evidence_class)} "
                f"({evidence_class}, counted once)"
            )
        else:
            explanation.append(
                f"+{weight} {group} group "
                f"({', '.join(members)}; counted once at the highest weight)"
            )
    score = min(100, score)
    if score >= 65:
        label = "high"
    elif score >= 35:
        label = "medium"
    else:
        label = "low"

    explanation.append(f"Heuristic score {score}/100 -> {label}.")
    families = sorted({evidence_family(cls) for cls in classes})
    if len(families) < len(classes):
        explanation.append(
            "Some evidence classes share an upstream family "
            f"({', '.join(families)}); treat them as related, not independent."
        )
    explanation.append(
        "This is a heuristic over evidence classes, not a calibrated "
        "probability. Correlated classes can still share upstream data."
    )
    if candidate.cdn is not None and candidate.cdn.verdict not in {"none", "unknown"}:
        explanation.append(
            "Weaker CDN signal present: "
            f"{candidate.cdn.detail} (not treated as proof of either hypothesis)."
        )
    return score, label, explanation


def classify(
    candidate: Candidate,
    *,
    validation_performed: bool,
    waf_detected: bool = False,
) -> str:
    """Assign one of the five states using only recorded evidence.

    ``validation_performed`` is True when at least one active check was
    attempted (even if it failed).  Skipped checks do not count as performed.
    """

    cdn_strong = bool(candidate.cdn and candidate.cdn.strong)
    if candidate.currently_resolves and waf_detected:
        # The address is the public edge of a WAF/CDN-fronted hostname, not the
        # hidden origin.  CDN detection can miss providers; this catches that.
        cdn_strong = True

    if cdn_strong:
        return CandidateState.NOT_SUPPORTED.value

    positive = _positive_classes(candidate)
    positive_groups = _positive_groups(candidate)

    if not validation_performed:
        if len(positive_groups) >= 2:
            return CandidateState.CORRELATED.value
        if positive_groups:
            return CandidateState.DISCOVERED.value
        return CandidateState.INCONCLUSIVE.value

    http_pass = candidate.has_validation("http_content", "pass")
    tls_pass = candidate.has_validation("tls_certificate", "pass")
    rdns_pass = candidate.has_validation("reverse_dns", "pass")
    had_error = any(check.status == "error" for check in candidate.validations)
    had_attempt = any(check.status in {"pass", "fail", "error"} for check in candidate.validations)

    if http_pass and (tls_pass or rdns_pass):
        return CandidateState.VALIDATED.value

    if not had_attempt:
        # Every check was skipped (for example, candidate out of scope).
        if len(positive_groups) >= 2:
            return CandidateState.CORRELATED.value
        if positive_groups:
            return CandidateState.DISCOVERED.value
        return CandidateState.INCONCLUSIVE.value

    if had_error and not (http_pass or tls_pass or rdns_pass):
        return CandidateState.INCONCLUSIVE.value

    if len(positive_groups) >= 2:
        # Passive correlation stands, but active checks did not support the
        # origin hypothesis.  The failed checks remain visible in the record.
        return CandidateState.CORRELATED.value

    # Validation ran without a supporting check.  With little or no passive
    # support, the evidence does not support the origin hypothesis.
    if not positive:
        return CandidateState.NOT_SUPPORTED.value
    return CandidateState.INCONCLUSIVE.value


def assess_candidate(
    candidate: Candidate,
    *,
    validation_performed: bool,
    waf_detected: bool = False,
) -> Candidate:
    """Compute confidence and state in place, returning the candidate."""

    candidate.state = classify(
        candidate,
        validation_performed=validation_performed,
        waf_detected=waf_detected,
    )
    score, label, explanation = compute_confidence(candidate)
    candidate.confidence_score = score
    candidate.confidence_label = label
    candidate.confidence_explanation = explanation
    return candidate


def rank_candidates(candidates: list[Candidate]) -> list[Candidate]:
    """Order candidates for human review.

    Highest heuristic evidence score first, then the number of positive
    evidence classes, then the lifecycle state, then the numeric address.
    The ordering is deterministic but it is not a probability ranking.
    """

    def key(candidate: Candidate):
        score = candidate.confidence_score
        score_value = -1 if score is None else int(score)
        address = ipaddress.ip_address(candidate.ip)
        return (
            -score_value,
            -len(_positive_classes(candidate)),
            -_STATE_RANK.get(candidate.state, 0),
            address.version,
            int(address),
        )

    return sorted(candidates, key=key)


def state_summary(candidates: list[Candidate]) -> dict[str, int]:
    summary = {state.value: 0 for state in CandidateState}
    for candidate in candidates:
        summary[candidate.state] = summary.get(candidate.state, 0) + 1
    return summary


_ = EvidenceClass  # keep the import explicit for readers of the weights table
