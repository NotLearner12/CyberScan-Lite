from core.terminology import (
    format_final_verdict,
    format_provider_agreement,
    format_provider_assessment,
    format_provider_status,
    format_scan_status,
    format_threat_assessment,
)
from services.report_service import normalize_verdict


def test_final_verdicts_use_cautious_canonical_labels():
    assert format_final_verdict("No Threats Detected") == "No Known Threats Detected"
    assert format_final_verdict("Clean") == "No Known Threats Detected"
    assert format_final_verdict("Unknown") == "Inconclusive"
    assert normalize_verdict("No Threats Detected") == "No Known Threats Detected"


def test_provider_status_and_assessment_are_separate():
    provider = {
        "provider_key": "malwarebazaar",
        "status": "not_found",
        "assessment": "unavailable",
        "found": False,
    }

    assert format_provider_status(provider["status"], provider) == "Not Found"
    assert format_provider_assessment(
        provider["assessment"],
        provider["status"],
    ) == "No Conclusion"


def test_found_provider_evidence_can_be_clean_or_inconclusive():
    assert format_provider_status("found") == "Found"
    assert format_provider_assessment("clean", "found") == (
        "No Malicious Evidence Detected"
    )
    assert format_provider_assessment("inconclusive", "found") == "Inconclusive"
    assert format_provider_assessment("unknown", "found") == "Inconclusive"


def test_operational_provider_states_do_not_look_clean():
    assert format_provider_status("unknown") == "Inconclusive"

    for status, expected in (
        ("unavailable", "Unavailable"),
        ("rate_limited", "Rate Limited"),
        ("timeout", "Timed Out"),
        ("auth_error", "Authentication Error"),
        ("error", "Provider Error"),
    ):
        assert format_provider_status(status) == expected
        assert format_provider_assessment("unknown", status) == "No Conclusion"


def test_threat_assessment_and_agreement_use_presentation_terms():
    assert format_threat_assessment("clean") == "No Known Malicious Evidence"
    assert format_threat_assessment("malicious") == "Malicious Evidence"
    assert format_threat_assessment("unknown") == "Inconclusive"
    assert format_provider_agreement(
        "Strong",
        assessment="clean",
        verdict="No Threats Detected",
    ) == "No Contradictory Malicious Evidence"
    assert format_provider_agreement(
        "Strong",
        assessment="malicious",
        verdict="Dangerous",
    ) == "Strong agreement"
    assert format_provider_agreement("Strong") == "Consistent"
    assert format_provider_agreement("Moderate") == "Consistent"
    assert format_provider_agreement(None) == "Not recorded"


def test_scan_execution_status_stays_separate_from_verdict():
    assert format_scan_status("completed") == "Completed"
    assert format_scan_status("partial") == "Partial"
    assert format_scan_status("error") == "Error"
    assert format_scan_status("pending") == "Pending"
