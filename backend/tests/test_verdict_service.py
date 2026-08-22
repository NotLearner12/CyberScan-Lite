import pytest

from services.verdict_service import (
    DANGEROUS,
    INCONCLUSIVE,
    NO_THREATS_DETECTED,
    SUSPICIOUS,
    build_final_verdict,
)


def low_risk_exe_local_analysis() -> dict:
    return {
        "extension": ".exe",
        "detected_type": ".exe",
        "file_category": "portable_executable",
        "mime_mismatch": False,
        "risk_score": 10,
        "risk_bucket": "Low",
        "findings": [
            "The filename uses an executable, installer, script, or runnable archive extension."
        ],
    }


def low_risk_text_local_analysis() -> dict:
    return {
        "extension": ".txt",
        "detected_type": ".txt",
        "file_category": "document",
        "mime_mismatch": False,
        "risk_score": 0,
        "risk_bucket": "Low",
        "findings": [
            "No basic local risk indicators detected."
        ],
    }


def test_clean_virustotal_result_returns_no_threats_detected():
    local_analysis = low_risk_exe_local_analysis()

    threat_intelligence = {
        "status": "found",
        "assessment": "clean",
        "stats": {
            "malicious": 0,
            "suspicious": 0,
            "undetected": 70,
            "harmless": 0,
            "timeout": 0,
        },
        "flagged_engines": [],
        "usable_engine_count": 70,
        "detection_ratio": "0/70",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "found",
                "assessment": "clean",
                "detection_ratio": "0/70",
            }
        ],
        "provider_summary": {
            "found": 1,
        },
        "providers_checked": [
            "virustotal",
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == NO_THREATS_DETECTED
    assert verdict["confidence"] == "Medium"
    assert verdict["potential_impact"] == "None confirmed"
    assert verdict["provider_agreement"] == "Strong"
    assert verdict["threat_assessment"] == "clean"
    assert verdict["detection_ratio"] == "0/70"


def test_high_specific_partial_detection_returns_dangerous_medium_confidence():
    local_analysis = low_risk_exe_local_analysis()

    threat_intelligence = {
        "status": "found",
        "assessment": "malicious",
        "stats": {
            "malicious": 5,
            "suspicious": 0,
            "undetected": 58,
            "harmless": 0,
            "timeout": 5,
            "type-unsupported": 11,
        },
        "flagged_engines": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "ClamAV",
                "category": "malicious",
                "result": "Win.Trojan.Ramnit-7440",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "Cylance",
                "category": "malicious",
                "result": "Unsafe",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "VirIT",
                "category": "malicious",
                "result": "Trojan.Win32.Cryptor.TM",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "Trapmine",
                "category": "malicious",
                "result": "suspicious.low.ml.score",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "APEX",
                "category": "malicious",
                "result": "Malicious",
            },
        ],
        "usable_engine_count": 63,
        "detection_ratio": "5/63",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "found",
                "assessment": "malicious",
                "detection_ratio": "5/63",
            }
        ],
        "provider_summary": {
            "found": 1,
        },
        "providers_checked": [
            "virustotal",
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == DANGEROUS
    assert verdict["confidence"] == "Medium"
    assert verdict["potential_impact"] == "High"
    assert verdict["provider_agreement"] == "Moderate"
    assert verdict["threat_assessment"] == "malicious"
    assert verdict["primary_threat_type"] == "Trojan-style detection"
    assert verdict["threat_label_quality"] == "high_specific"


def test_generic_multi_detection_does_not_become_dangerous_by_count_alone():
    local_analysis = low_risk_exe_local_analysis()

    threat_intelligence = {
        "status": "found",
        "assessment": "malicious",
        "stats": {
            "malicious": 5,
            "suspicious": 0,
            "undetected": 95,
            "harmless": 0,
        },
        "flagged_engines": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineA",
                "category": "malicious",
                "result": "Generic.ML.Suspicious",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineB",
                "category": "malicious",
                "result": "Unsafe",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineC",
                "category": "malicious",
                "result": "Malicious",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineD",
                "category": "malicious",
                "result": "heuristic.ml.score",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineE",
                "category": "malicious",
                "result": "generic.packed.suspicious",
            },
        ],
        "usable_engine_count": 100,
        "detection_ratio": "5/100",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "found",
                "assessment": "malicious",
                "detection_ratio": "5/100",
            }
        ],
        "provider_summary": {
            "found": 1,
        },
        "providers_checked": [
            "virustotal",
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == SUSPICIOUS
    assert verdict["confidence"] == "Low"
    assert verdict["threat_label_quality"] == "generic_or_ml"


def test_single_susgen_detection_is_treated_as_generic_low_confidence():
    local_analysis = low_risk_exe_local_analysis()

    threat_intelligence = {
        "status": "found",
        "assessment": "malicious",
        "stats": {
            "malicious": 1,
            "suspicious": 0,
            "undetected": 69,
            "harmless": 0,
        },
        "flagged_engines": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "MaxSecure",
                "category": "malicious",
                "result": "Trojan.Malware.11973.susgen",
            }
        ],
        "usable_engine_count": 70,
        "detection_ratio": "1/70",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "found",
                "assessment": "malicious",
                "detection_ratio": "1/70",
            }
        ],
        "provider_summary": {
            "found": 1,
        },
        "providers_checked": [
            "virustotal",
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == SUSPICIOUS
    assert verdict["confidence"] == "Low"
    assert verdict["provider_agreement"] == "Weak"
    assert verdict["threat_label_quality"] == "generic_or_ml"


def test_clean_virustotal_but_malwarebazaar_known_malware_becomes_dangerous():
    local_analysis = low_risk_exe_local_analysis()

    threat_intelligence = {
        "status": "found",
        "assessment": "malicious",
        "stats": {
            "malicious": 1,
            "suspicious": 0,
            "undetected": 70,
            "harmless": 0,
        },
        "flagged_engines": [
            {
                "provider_key": "malwarebazaar",
                "provider_name": "MalwareBazaar",
                "engine_name": "MalwareBazaar",
                "category": "malicious",
                "result": "ExampleTrojan",
                "method": "malwarebazaar_hash_lookup",
            }
        ],
        "usable_engine_count": 71,
        "detection_ratio": "1/71",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "found",
                "assessment": "clean",
                "detection_ratio": "0/70",
            },
            {
                "provider_key": "malwarebazaar",
                "provider_name": "MalwareBazaar",
                "status": "found",
                "assessment": "malicious",
                "detection_ratio": "1/1",
            },
        ],
        "provider_summary": {
            "found": 2,
        },
        "providers_checked": [
            "virustotal",
            "malwarebazaar",
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == DANGEROUS
    assert verdict["confidence"] == "Medium"
    assert verdict["threat_assessment"] == "malicious"
    assert verdict["primary_threat_type"] == "Trojan-style detection"
    assert verdict["potential_impact"] == "High"


def test_clean_virustotal_and_unknown_malwarebazaar_stays_clean():
    local_analysis = low_risk_exe_local_analysis()

    threat_intelligence = {
        "status": "found",
        "assessment": "clean",
        "stats": {
            "malicious": 0,
            "suspicious": 0,
            "undetected": 70,
            "harmless": 0,
        },
        "flagged_engines": [],
        "usable_engine_count": 70,
        "detection_ratio": "0/70",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "found",
                "assessment": "clean",
                "detection_ratio": "0/70",
            },
            {
                "provider_key": "malwarebazaar",
                "provider_name": "MalwareBazaar",
                "status": "unknown",
                "assessment": "unavailable",
                "detection_ratio": None,
            },
        ],
        "provider_summary": {
            "found": 1,
            "unknown": 1,
        },
        "providers_checked": [
            "virustotal",
            "malwarebazaar",
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == NO_THREATS_DETECTED
    assert verdict["confidence"] == "Medium"
    assert verdict["potential_impact"] == "None confirmed"
    assert verdict["threat_assessment"] == "clean"


def test_unknown_hash_returns_inconclusive():
    local_analysis = low_risk_text_local_analysis()

    threat_intelligence = {
        "status": "unknown",
        "assessment": "unavailable",
        "stats": None,
        "flagged_engines": [],
        "usable_engine_count": 0,
        "detection_ratio": None,
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "unknown",
                "assessment": "unavailable",
                "detection_ratio": None,
            }
        ],
        "provider_summary": {
            "unknown": 1,
        },
        "providers_checked": [
            "virustotal",
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == INCONCLUSIVE
    assert verdict["confidence"] == "Low"
    assert verdict["threat_assessment"] == "unknown"


def test_hybrid_malicious_report_is_suspicious_evidence_without_engine_counts():
    threat_intelligence = {
        "status": "found",
        "assessment": "malicious",
        "provider_results": [
            {
                "provider_key": "hybrid_analysis",
                "status": "found",
                "assessment": "malicious",
                "classification": "malicious",
                "flagged_engines": [],
            },
        ],
    }

    verdict = build_final_verdict(
        local_analysis=low_risk_text_local_analysis(),
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == SUSPICIOUS
    assert verdict["detection_count"] == 1
    assert verdict["malicious_count"] == 1


def test_circl_found_is_context_only_and_remains_inconclusive():
    threat_intelligence = {
        "status": "found",
        "assessment": "inconclusive",
        "provider_results": [
            {
                "provider_key": "circl",
                "status": "found",
                "assessment": "inconclusive",
                "classification": "unknown",
            },
        ],
    }

    verdict = build_final_verdict(
        local_analysis=low_risk_text_local_analysis(),
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == INCONCLUSIVE
    assert verdict["detection_count"] == 0


def test_zero_detection_virustotal_without_usable_coverage_is_not_clean():
    threat_intelligence = {
        "status": "found",
        "assessment": "clean",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "status": "found",
                "assessment": "clean",
                "classification": "not_detected",
                "detection_ratio": "0/0",
                "usable_engine_count": 0,
            },
        ],
    }

    verdict = build_final_verdict(
        local_analysis=low_risk_text_local_analysis(),
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == INCONCLUSIVE


@pytest.mark.parametrize(
    "status",
    ["disabled", "unavailable", "error", "not_found"],
)
def test_unavailable_or_not_found_provider_is_not_clean(status: str):
    threat_intelligence = {
        "status": status,
        "assessment": "unavailable",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "status": status,
                "assessment": "unavailable",
                "classification": "not_found" if status == "not_found" else "unknown",
            },
        ],
    }

    verdict = build_final_verdict(
        local_analysis=low_risk_text_local_analysis(),
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == INCONCLUSIVE
    assert verdict["threat_assessment"] == "unknown"
def test_malwarebazaar_and_virustotal_malicious_becomes_high_confidence():
    local_analysis = low_risk_exe_local_analysis()

    threat_intelligence = {
        "status": "found",
        "assessment": "malicious",
        "stats": {
            "malicious": 6,
            "suspicious": 0,
            "undetected": 65,
            "harmless": 0,
        },
        "flagged_engines": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "ClamAV",
                "category": "malicious",
                "result": "Win.Trojan.Ramnit-7440",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "VirIT",
                "category": "malicious",
                "result": "Trojan.Win32.Cryptor.TM",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineA",
                "category": "malicious",
                "result": "Trojan.Loader",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineB",
                "category": "malicious",
                "result": "Malicious",
            },
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": "EngineC",
                "category": "malicious",
                "result": "Unsafe",
            },
            {
                "provider_key": "malwarebazaar",
                "provider_name": "MalwareBazaar",
                "engine_name": "MalwareBazaar",
                "category": "malicious",
                "result": "ExampleTrojan",
                "method": "malwarebazaar_hash_lookup",
            },
        ],
        "usable_engine_count": 71,
        "detection_ratio": "6/71",
        "provider_results": [
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "status": "found",
                "assessment": "malicious",
                "detection_ratio": "5/70",
            },
            {
                "provider_key": "malwarebazaar",
                "provider_name": "MalwareBazaar",
                "status": "found",
                "assessment": "malicious",
                "detection_ratio": "1/1",
            },
        ],
    }

    verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    assert verdict["category"] == DANGEROUS
    assert verdict["confidence"] == "High"
    assert verdict["provider_agreement"] == "Strong"
    assert verdict["threat_assessment"] == "malicious"
    assert verdict["primary_threat_type"] == "Trojan-style detection"
