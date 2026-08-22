"""Canonical CyberScan presentation vocabulary.

Provider and verdict services keep machine values such as ``clean``,
``not_found`` and ``inconclusive`` stable for logic and compatibility.  This
module translates those values at presentation boundaries only.

Important semantic rules: not_found is not unavailable or clean, found is not
safe, zero detections are not a guarantee, status is not assessment, and scan
execution status is not a verdict.
"""

from typing import Any


FINAL_VERDICT_LABELS = {
    "clean": "No Known Threats Detected",
    "no_threats_detected": "No Known Threats Detected",
    "no_known_threats_detected": "No Known Threats Detected",
    "suspicious": "Suspicious",
    "dangerous": "Dangerous",
    "malicious": "Dangerous",
    "inconclusive": "Inconclusive",
    "unknown": "Inconclusive",
}

PROVIDER_STATUS_LABELS = {
    "found": "Found",
    "not_found": "Not Found",
    "unknown": "Inconclusive",
    "unavailable": "Unavailable",
    "disabled": "Unavailable",
    "rate_limited": "Rate Limited",
    "timeout": "Timed Out",
    "auth_error": "Authentication Error",
    "error": "Provider Error",
    "provider_error": "Provider Error",
}

PROVIDER_ASSESSMENT_LABELS = {
    "clean": "No Malicious Evidence Detected",
    "malicious": "Malicious Evidence Detected",
    "suspicious": "Suspicious Evidence Detected",
    "inconclusive": "Inconclusive",
}


def normalize_key(value: Any) -> str:
    return (
        str(value or "")
        .strip()
        .lower()
        .replace("-", "_")
        .replace(" ", "_")
    )


def format_final_verdict(value: Any) -> str:
    return FINAL_VERDICT_LABELS.get(
        normalize_key(value),
        FINAL_VERDICT_LABELS["inconclusive"],
    )


def format_provider_status(
    status: Any,
    provider: dict[str, Any] | None = None,
) -> str:
    provider = provider or {}
    status_key = normalize_key(status)
    classification_key = normalize_key(provider.get("classification"))

    # Older cached MalwareBazaar rows used unknown/unavailable for a definitive
    # repository miss; retain the evidence while showing the current term.
    if (
        normalize_key(provider.get("provider_key")) == "malwarebazaar"
        and status_key in {"unknown", "unavailable"}
        and (
            provider.get("found") is False
            or classification_key == "not_found"
        )
    ):
        return PROVIDER_STATUS_LABELS["not_found"]

    return PROVIDER_STATUS_LABELS.get(
        status_key,
        "Unavailable",
    )


def format_provider_assessment(
    assessment: Any,
    status: Any = None,
) -> str:
    assessment_key = normalize_key(assessment)
    status_key = normalize_key(status)

    if assessment_key in PROVIDER_ASSESSMENT_LABELS:
        return PROVIDER_ASSESSMENT_LABELS[assessment_key]

    if status_key == "inconclusive" or (
        assessment_key == "unknown" and status_key == "found"
    ):
        return PROVIDER_ASSESSMENT_LABELS["inconclusive"]

    # Operational misses/failures provide no conclusion, not a clean result.
    return "No Conclusion"


def format_threat_assessment(assessment: Any) -> str:
    assessment_key = normalize_key(assessment)

    if assessment_key == "clean":
        return "No Known Malicious Evidence"

    if assessment_key == "suspicious":
        return "Suspicious Evidence"

    if assessment_key in {"malicious", "dangerous"}:
        return "Malicious Evidence"

    return "Inconclusive"


def format_provider_agreement(
    value: Any,
    *,
    assessment: Any = None,
    verdict: Any = None,
) -> str:
    agreement_key = normalize_key(value)
    assessment_key = normalize_key(assessment)
    verdict_key = normalize_key(verdict)

    if not agreement_key:
        return "Not recorded"

    if agreement_key == "strong":
        if (
            assessment_key in {"malicious", "suspicious"}
            or verdict_key in {"dangerous", "malicious"}
        ):
            return "Strong agreement"

        if assessment_key == "clean" or verdict_key in {
            "clean",
            "no_threats_detected",
            "no_known_threats_detected",
        }:
            return "No Contradictory Malicious Evidence"

        # The clean-path algorithm measures broad usable coverage, not several
        # independent providers agreeing that a file is safe.
        return "Consistent"

    if agreement_key == "moderate":
        return "Consistent"

    if agreement_key == "weak":
        return "Limited consistency"

    return "Insufficient evidence"


def format_scan_status(value: Any) -> str:
    status_key = normalize_key(value)

    if status_key in {"completed", "complete"}:
        return "Completed"

    if status_key == "partial":
        return "Partial"

    if status_key in {"error", "failed"}:
        return "Error"

    if status_key in {"pending", "queued"}:
        return "Pending"

    if status_key in {"running", "scanning"}:
        return "Running"

    return str(value) if value else "—"
