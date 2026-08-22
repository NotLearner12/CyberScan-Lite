from typing import Any


NO_THREATS_DETECTED = "No Threats Detected"
SUSPICIOUS = "Suspicious"
DANGEROUS = "Dangerous"
INCONCLUSIVE = "Inconclusive"


POTENTIAL_IMPACT_NONE_CONFIRMED = "None confirmed"
POTENTIAL_IMPACT_UNKNOWN = "Unknown"
POTENTIAL_IMPACT_LOW = "Low"
POTENTIAL_IMPACT_MEDIUM = "Medium"
POTENTIAL_IMPACT_HIGH = "High"
POTENTIAL_IMPACT_CRITICAL = "Critical"


PROVIDER_AGREEMENT_INSUFFICIENT = "Insufficient"
PROVIDER_AGREEMENT_WEAK = "Weak"
PROVIDER_AGREEMENT_MODERATE = "Moderate"
PROVIDER_AGREEMENT_STRONG = "Strong"


THREAT_ASSESSMENT_CLEAN = "clean"
THREAT_ASSESSMENT_SUSPICIOUS = "suspicious"
THREAT_ASSESSMENT_MALICIOUS = "malicious"
THREAT_ASSESSMENT_NOT_ENOUGH_DATA = "unknown"


PRIMARY_THREAT_NONE = "None confirmed"
PRIMARY_THREAT_UNKNOWN = "Unknown"
PRIMARY_THREAT_GENERIC = "Generic or machine-learning detection"
PRIMARY_THREAT_PUA = "Potentially unwanted or riskware-style detection"
PRIMARY_THREAT_MINER = "Miner or cryptominer-style detection"
PRIMARY_THREAT_HACKTOOL = "Hacktool or abuse-tool detection"
PRIMARY_THREAT_TROJAN = "Trojan-style detection"
PRIMARY_THREAT_STEALER = "Credential theft or infostealer-style detection"
PRIMARY_THREAT_BACKDOOR = "Backdoor or remote-access detection"
PRIMARY_THREAT_WORM = "Worm or botnet-style detection"
PRIMARY_THREAT_RANSOMWARE = "Ransomware-style detection"
PRIMARY_THREAT_WIPER = "Wiper or destructive-malware detection"
PRIMARY_THREAT_ROOTKIT = "Rootkit or bootkit-style detection"


LABEL_QUALITY_NONE = "none"
LABEL_QUALITY_GENERIC = "generic_or_ml"
LABEL_QUALITY_MEDIUM_SPECIFIC = "medium_specific"
LABEL_QUALITY_HIGH_SPECIFIC = "high_specific"
LABEL_QUALITY_CRITICAL_SPECIFIC = "critical_specific"
LABEL_QUALITY_MIXED = "mixed"


NO_LOCAL_FINDINGS_MESSAGE = "No basic local risk indicators detected."


CRITICAL_THREAT_KEYWORDS = {
    "ransomware",
    "ransom",
    "locker",
    "cryptolocker",
    "wannacry",
    "lockbit",
    "ryuk",
    "conti",
    "wiper",
    "wipe",
    "destroyer",
    "bootkit",
    "rootkit",
}


HIGH_THREAT_KEYWORDS = {
    "stealer",
    "infostealer",
    "credential",
    "password",
    "keylogger",
    "spyware",
    "backdoor",
    "rat",
    "remote access",
    "trojan",
    "worm",
    "botnet",
    "banker",
    "loader",
    "dropper",
    "ramnit",
    "emotet",
    "cryptor",
}


MEDIUM_THREAT_KEYWORDS = {
    "adware",
    "pua",
    "pup",
    "potentially unwanted",
    "riskware",
    "hacktool",
    "miner",
    "coinminer",
    "cryptominer",
}


GENERIC_DETECTION_KEYWORDS = {
    "generic",
    "heuristic",
    "heur",
    "ml",
    "machinelearning",
    "machine learning",
    "suspicious",
    "unsafe",
    "malicious",
    "grayware",
    "greyware",
    "packed",
    "confidence",
    "score",
    "susgen",
}


PRIMARY_THREAT_PATTERNS = [
    (
        PRIMARY_THREAT_RANSOMWARE,
        {"ransomware", "ransom", "locker", "cryptolocker", "wannacry", "lockbit", "ryuk", "conti"},
    ),
    (
        PRIMARY_THREAT_WIPER,
        {"wiper", "wipe", "destroyer"},
    ),
    (
        PRIMARY_THREAT_ROOTKIT,
        {"rootkit", "bootkit"},
    ),
    (
        PRIMARY_THREAT_STEALER,
        {"stealer", "infostealer", "credential", "password", "keylogger", "spyware", "banker"},
    ),
    (
        PRIMARY_THREAT_BACKDOOR,
        {"backdoor", "rat", "remote access"},
    ),
    (
        PRIMARY_THREAT_WORM,
        {"worm", "botnet"},
    ),
    (
        PRIMARY_THREAT_TROJAN,
        {"trojan", "ramnit", "emotet", "loader", "dropper", "cryptor"},
    ),
    (
        PRIMARY_THREAT_MINER,
        {"miner", "coinminer", "cryptominer"},
    ),
    (
        PRIMARY_THREAT_HACKTOOL,
        {"hacktool"},
    ),
    (
        PRIMARY_THREAT_PUA,
        {"adware", "pua", "pup", "potentially unwanted", "riskware"},
    ),
]


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value if value is not None else default)
    except (TypeError, ValueError):
        return default


def normalize_key(value: Any) -> str:
    return (
        str(value or "")
        .strip()
        .lower()
        .replace("-", "_")
        .replace(" ", "_")
    )


def create_verdict(
    category: str,
    confidence: str,
    reasoning: str,
    recommendation: str,
    potential_impact: str = POTENTIAL_IMPACT_UNKNOWN,
    provider_agreement: str = PROVIDER_AGREEMENT_INSUFFICIENT,
    detection_ratio: str | None = None,
    threat_assessment: str | None = None,
    primary_threat_type: str | None = None,
    threat_label_quality: str | None = None,
    detection_count: int = 0,
    malicious_count: int = 0,
    suspicious_count: int = 0,
    usable_engine_count: int = 0,
    detection_percentage: float = 0.0,
) -> dict[str, Any]:
    return {
        "category": category,
        "confidence": confidence,
        "reasoning": reasoning,
        "recommendation": recommendation,
        "potential_impact": potential_impact,
        "provider_agreement": provider_agreement,
        "detection_ratio": detection_ratio,
        "threat_assessment": threat_assessment,
        "primary_threat_type": primary_threat_type,
        "threat_label_quality": threat_label_quality,
        "detection_count": detection_count,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "usable_engine_count": usable_engine_count,
        "detection_percentage": round(detection_percentage, 2),

        # Frontend compatibility fields.
        "decision": category,
        "verdict": category,
        "label": category,
        "reason": reasoning,
    }


def get_meaningful_local_findings(local_analysis: dict[str, Any]) -> list[str]:
    raw_findings = local_analysis.get("findings", [])

    if not isinstance(raw_findings, list):
        return []

    findings: list[str] = []

    for finding in raw_findings:
        if not isinstance(finding, str):
            continue

        cleaned_finding = finding.strip()

        if not cleaned_finding:
            continue

        if cleaned_finding == NO_LOCAL_FINDINGS_MESSAGE:
            continue

        findings.append(cleaned_finding)

    return findings


def build_local_evidence_summary(local_analysis: dict[str, Any]) -> str:
    if local_analysis.get("analysis_performed") is False:
        return "Local file analysis was not performed for this hash-only lookup."

    local_risk_score = safe_int(local_analysis.get("risk_score", 0))
    local_risk_bucket = normalize_key(local_analysis.get("risk_bucket", "low"))
    findings = get_meaningful_local_findings(local_analysis)

    if local_risk_score <= 0 or not findings:
        return "Basic local checks found no risk indicators."

    if local_risk_bucket == "low":
        if len(findings) == 1:
            return f"Basic local analysis recorded one low-risk indicator: {findings[0]}"

        return (
            f"Basic local analysis recorded {len(findings)} low-risk indicators, "
            "but no major structural anomaly was identified."
        )

    if local_risk_bucket == "medium":
        return "Basic local analysis recorded indicators that require caution."

    if local_risk_bucket == "high":
        return "Basic local analysis recorded high-risk structural or file-identity indicators."

    return "Basic local analysis recorded indicators requiring additional review."


def get_provider_map(threat_intelligence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    provider_map: dict[str, dict[str, Any]] = {}

    providers = threat_intelligence.get("providers")
    if isinstance(providers, dict):
        for provider_key, provider_result in providers.items():
            if isinstance(provider_result, dict):
                provider_map[normalize_key(provider_key)] = provider_result

    provider_results = threat_intelligence.get("provider_results", [])
    if isinstance(provider_results, list):
        for provider_result in provider_results:
            if not isinstance(provider_result, dict):
                continue

            provider_key = normalize_key(
                provider_result.get("provider_key")
                or provider_result.get("provider")
                or provider_result.get("provider_name")
            )

            if provider_key:
                provider_map[provider_key] = provider_result

    for direct_key in ("virustotal", "malwarebazaar", "hybrid_analysis", "circl"):
        direct_result = threat_intelligence.get(direct_key)
        if isinstance(direct_result, dict):
            provider_map[direct_key] = direct_result

    return provider_map


def get_provider(
    threat_intelligence: dict[str, Any],
    provider_key: str,
) -> dict[str, Any]:
    return get_provider_map(threat_intelligence).get(provider_key, {})


def get_provider_status(provider_result: dict[str, Any]) -> str:
    return normalize_key(provider_result.get("status"))


def get_provider_classification(provider_result: dict[str, Any]) -> str:
    return normalize_key(
        provider_result.get("classification")
        or provider_result.get("assessment")
    )


def provider_is_available(provider_result: dict[str, Any]) -> bool:
    return get_provider_status(provider_result) in {
        "available",
        "found",
    }


def provider_is_limited(provider_result: dict[str, Any]) -> bool:
    return get_provider_status(provider_result) in {
        "timeout",
        "rate_limited",
        "auth_error",
        "unavailable",
        "provider_error",
        "error",
        "limited",
    }


def has_available_provider(threat_intelligence: dict[str, Any]) -> bool:
    return any(
        provider_is_available(provider)
        for provider in get_provider_map(threat_intelligence).values()
    )


def has_limited_provider(threat_intelligence: dict[str, Any]) -> bool:
    return any(
        provider_is_limited(provider)
        for provider in get_provider_map(threat_intelligence).values()
    )


def malwarebazaar_is_malicious(threat_intelligence: dict[str, Any]) -> bool:
    malwarebazaar = get_provider(threat_intelligence, "malwarebazaar")

    if not malwarebazaar:
        return False

    if malwarebazaar.get("found") is True:
        return True

    if get_provider_classification(malwarebazaar) == "malicious":
        return True

    if get_provider_status(malwarebazaar) in {"found", "malicious"}:
        return True

    return False


def malwarebazaar_is_not_found(threat_intelligence: dict[str, Any]) -> bool:
    malwarebazaar = get_provider(threat_intelligence, "malwarebazaar")

    if not malwarebazaar:
        return False

    if malwarebazaar.get("found") is False:
        return True

    return get_provider_classification(malwarebazaar) == "not_found"


def get_virustotal(threat_intelligence: dict[str, Any]) -> dict[str, Any]:
    return get_provider(threat_intelligence, "virustotal")


def get_virustotal_stats(threat_intelligence: dict[str, Any]) -> dict[str, Any]:
    virustotal = get_virustotal(threat_intelligence)

    if not isinstance(virustotal, dict):
        return {}

    details = virustotal.get("details", {})

    if not isinstance(details, dict):
        return {}

    stats = details.get("last_analysis_stats", {})

    if isinstance(stats, dict):
        return stats

    return {}


def parse_detection_ratio(value: Any) -> tuple[int, int] | None:
    if not isinstance(value, str):
        return None

    cleaned_value = value.strip()

    if "/" not in cleaned_value:
        return None

    left, right = cleaned_value.split("/", 1)

    detected = safe_int(left, default=-1)
    total = safe_int(right, default=-1)

    if detected < 0 or total < 0:
        return None

    return detected, total


def get_usable_engine_count(threat_intelligence: dict[str, Any]) -> int:
    direct_engine_count = safe_int(
        threat_intelligence.get("engines_checked")
        or threat_intelligence.get("usable_engine_count")
        or threat_intelligence.get("total_engines")
        or 0
    )

    if direct_engine_count > 0:
        return direct_engine_count

    virustotal = get_virustotal(threat_intelligence)

    if isinstance(virustotal, dict):
        vt_engine_count = safe_int(
            virustotal.get("engines_checked")
            or virustotal.get("total_engines")
            or virustotal.get("usable_engine_count")
            or 0
        )

        if vt_engine_count > 0:
            return vt_engine_count

    stats = get_virustotal_stats(threat_intelligence)

    if stats:
        return sum(safe_int(value, 0) for value in stats.values())

    ratio = parse_detection_ratio(threat_intelligence.get("detection_ratio"))

    if ratio:
        _, total = ratio
        return total

    if isinstance(virustotal, dict):
        ratio = parse_detection_ratio(virustotal.get("detection_ratio"))

        if ratio:
            _, total = ratio
            return total

    return 0


def get_detection_counts(threat_intelligence: dict[str, Any]) -> tuple[int, int]:
    malicious = 0
    suspicious = 0

    stats = threat_intelligence.get("stats", {})
    if isinstance(stats, dict):
        malicious = safe_int(stats.get("malicious", 0))
        suspicious = safe_int(stats.get("suspicious", 0))

    if malicious == 0 and suspicious == 0:
        malicious = safe_int(threat_intelligence.get("malicious_count", 0))
        suspicious = safe_int(threat_intelligence.get("suspicious_count", 0))

    virustotal = get_virustotal(threat_intelligence)
    if malicious == 0 and suspicious == 0 and isinstance(virustotal, dict):
        malicious = safe_int(virustotal.get("malicious_count", 0))
        suspicious = safe_int(virustotal.get("suspicious_count", 0))

    vt_stats = get_virustotal_stats(threat_intelligence)
    if malicious == 0 and suspicious == 0 and vt_stats:
        malicious = safe_int(vt_stats.get("malicious", 0))
        suspicious = safe_int(vt_stats.get("suspicious", 0))

    if malicious == 0 and suspicious == 0:
        ratio = parse_detection_ratio(threat_intelligence.get("detection_ratio"))

        if ratio:
            detected, _ = ratio
            suspicious = detected

    if malicious == 0 and suspicious == 0 and isinstance(virustotal, dict):
        ratio = parse_detection_ratio(virustotal.get("detection_ratio"))

        if ratio:
            detected, _ = ratio
            suspicious = detected

    if malicious == 0 and suspicious == 0:
        hybrid_analysis = get_provider(
            threat_intelligence,
            "hybrid_analysis",
        )
        if provider_is_available(hybrid_analysis):
            classification = get_provider_classification(hybrid_analysis)
            if classification == "malicious":
                malicious = 1
            elif classification == "suspicious":
                suspicious = 1

    return malicious, suspicious


def get_detection_ratio(
    threat_intelligence: dict[str, Any],
    detection_count: int,
    usable_engine_count: int,
) -> str | None:
    ratio = threat_intelligence.get("detection_ratio")

    if isinstance(ratio, str) and ratio.strip():
        return ratio.strip()

    virustotal = get_virustotal(threat_intelligence)

    if isinstance(virustotal, dict):
        vt_ratio = virustotal.get("detection_ratio")

        if isinstance(vt_ratio, str) and vt_ratio.strip():
            return vt_ratio.strip()

    if usable_engine_count > 0:
        return f"{detection_count}/{usable_engine_count}"

    return None


def virustotal_has_clean_report(threat_intelligence: dict[str, Any]) -> bool:
    virustotal = get_virustotal(threat_intelligence)

    if not isinstance(virustotal, dict):
        return False

    if not provider_is_available(virustotal):
        return False

    classification = get_provider_classification(virustotal)
    malicious = safe_int(virustotal.get("malicious_count", 0))
    suspicious = safe_int(virustotal.get("suspicious_count", 0))

    if malicious > 0 or suspicious > 0:
        return False

    usable_engine_count = safe_int(
        virustotal.get("usable_engine_count")
        or virustotal.get("engines_checked")
        or 0
    )

    if (
        classification in {"not_detected", "clean"}
        and usable_engine_count > 0
    ):
        return True

    ratio = parse_detection_ratio(virustotal.get("detection_ratio"))

    if ratio:
        detected, total = ratio
        return detected == 0 and total > 0

    return False


def get_detection_labels(threat_intelligence: dict[str, Any]) -> list[str]:
    labels: list[str] = []
    provider_map = get_provider_map(threat_intelligence)

    possible_engine_lists: list[Any] = [
        threat_intelligence.get("flagged_engines", []),
    ]

    virustotal = provider_map.get("virustotal", {})
    if isinstance(virustotal, dict):
        possible_engine_lists.append(virustotal.get("flagged_engines", []))

        details = virustotal.get("details", {})
        if isinstance(details, dict):
            possible_engine_lists.append(details.get("meaningful_detections", []))

    for engine_list in possible_engine_lists:
        if not isinstance(engine_list, list):
            continue

        for engine in engine_list:
            if not isinstance(engine, dict):
                continue

            result = engine.get("result")
            if isinstance(result, str) and result.strip():
                labels.append(result.strip())

    malwarebazaar = provider_map.get("malwarebazaar", {})
    if isinstance(malwarebazaar, dict) and malwarebazaar.get("found") is True:
        details = malwarebazaar.get("details", {})

        if isinstance(details, dict):
            signature = details.get("signature")
            if isinstance(signature, str) and signature.strip():
                labels.append(signature.strip())

            tags = details.get("tags", [])
            if isinstance(tags, list):
                for tag in tags:
                    if isinstance(tag, str) and tag.strip():
                        labels.append(tag.strip())

    return labels


def label_contains_keyword(label: str, keywords: set[str]) -> bool:
    lowered_label = label.lower()
    return any(keyword in lowered_label for keyword in keywords)


def classify_label_severity(label: str) -> str:
    # Some engines include a broad family word such as "Trojan" alongside
    # an explicitly generic susgen label. Treat that combination as generic
    # evidence rather than specific high-confidence attribution.
    if "susgen" in label.lower():
        return "generic"

    if label_contains_keyword(label, CRITICAL_THREAT_KEYWORDS):
        return "critical"

    if label_contains_keyword(label, HIGH_THREAT_KEYWORDS):
        return "high"

    if label_contains_keyword(label, MEDIUM_THREAT_KEYWORDS):
        return "medium"

    if label_contains_keyword(label, GENERIC_DETECTION_KEYWORDS):
        return "generic"

    return "unclassified"


def classify_detection_labels(labels: list[str]) -> dict[str, int | str | bool]:
    critical_count = 0
    high_count = 0
    medium_count = 0
    generic_count = 0
    unclassified_count = 0

    for label in labels:
        severity = classify_label_severity(label)

        if severity == "critical":
            critical_count += 1
        elif severity == "high":
            high_count += 1
        elif severity == "medium":
            medium_count += 1
        elif severity == "generic":
            generic_count += 1
        else:
            unclassified_count += 1

    specific_risk_count = critical_count + high_count + medium_count

    mostly_generic = (
        bool(labels)
        and specific_risk_count == 0
        and generic_count > 0
        and unclassified_count == 0
    )

    if critical_count > 0:
        label_quality = LABEL_QUALITY_CRITICAL_SPECIFIC
    elif high_count > 0:
        label_quality = LABEL_QUALITY_HIGH_SPECIFIC
    elif medium_count > 0:
        label_quality = LABEL_QUALITY_MEDIUM_SPECIFIC
    elif mostly_generic:
        label_quality = LABEL_QUALITY_GENERIC
    elif labels:
        label_quality = LABEL_QUALITY_MIXED
    else:
        label_quality = LABEL_QUALITY_NONE

    return {
        "critical_count": critical_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "generic_count": generic_count,
        "unclassified_count": unclassified_count,
        "specific_risk_count": specific_risk_count,
        "mostly_generic": mostly_generic,
        "label_quality": label_quality,
    }


def get_primary_threat_type(
    labels: list[str],
    detection_count: int,
    is_clean_result: bool = False,
) -> str:
    if is_clean_result:
        return PRIMARY_THREAT_NONE

    if detection_count <= 0:
        return PRIMARY_THREAT_UNKNOWN

    for primary_threat_type, keywords in PRIMARY_THREAT_PATTERNS:
        for label in labels:
            if label_contains_keyword(label, keywords):
                return primary_threat_type

    if labels:
        return PRIMARY_THREAT_GENERIC

    return PRIMARY_THREAT_UNKNOWN


def estimate_potential_impact(
    labels: list[str],
    detection_count: int,
    is_clean_result: bool = False,
) -> str:
    if detection_count <= 0:
        if is_clean_result:
            return POTENTIAL_IMPACT_NONE_CONFIRMED

        return POTENTIAL_IMPACT_UNKNOWN

    for label in labels:
        if label_contains_keyword(label, CRITICAL_THREAT_KEYWORDS):
            return POTENTIAL_IMPACT_CRITICAL

    for label in labels:
        if label_contains_keyword(label, HIGH_THREAT_KEYWORDS):
            return POTENTIAL_IMPACT_HIGH

    for label in labels:
        if label_contains_keyword(label, MEDIUM_THREAT_KEYWORDS):
            return POTENTIAL_IMPACT_MEDIUM

    return POTENTIAL_IMPACT_MEDIUM


def get_provider_agreement_for_detections(
    detection_count: int,
    malicious: int,
    detection_percentage: float,
) -> str:
    if malicious >= 10 or detection_percentage >= 15:
        return PROVIDER_AGREEMENT_STRONG

    if detection_count >= 5 or detection_percentage >= 7:
        return PROVIDER_AGREEMENT_MODERATE

    if detection_count >= 1:
        return PROVIDER_AGREEMENT_WEAK

    return PROVIDER_AGREEMENT_INSUFFICIENT


def get_provider_agreement_for_clean_result(
    usable_engine_count: int,
    malwarebazaar_not_found: bool,
) -> str:
    if usable_engine_count >= 50:
        return PROVIDER_AGREEMENT_STRONG

    if usable_engine_count >= 15:
        return PROVIDER_AGREEMENT_MODERATE

    if usable_engine_count > 0 or malwarebazaar_not_found:
        return PROVIDER_AGREEMENT_WEAK

    return PROVIDER_AGREEMENT_INSUFFICIENT


def virustotal_has_detection_evidence(
    threat_intelligence: dict[str, Any],
) -> bool:
    virustotal = get_virustotal(threat_intelligence)
    if not isinstance(virustotal, dict):
        return False

    if get_provider_classification(virustotal) in {
        "malicious",
        "suspicious",
    }:
        return True

    if (
        safe_int(virustotal.get("malicious_count", 0)) > 0
        or safe_int(virustotal.get("suspicious_count", 0)) > 0
    ):
        return True

    detection_ratio = parse_detection_ratio(
        virustotal.get("detection_ratio")
    )

    return bool(
        detection_ratio
        and detection_ratio[0] > 0
    )


def build_detection_description(
    detection_count: int,
    malicious: int,
    suspicious: int,
    usable_engine_count: int,
) -> str:
    if usable_engine_count <= 0:
        return (
            f"Reputation checks reported {detection_count} malicious or suspicious "
            "detections, but the usable engine count was unavailable."
        )

    engine_word = "engine" if usable_engine_count == 1 else "engines"

    return (
        f"Reputation checks reported {detection_count}/{usable_engine_count} "
        f"malicious or suspicious detections across usable security {engine_word} "
        f"({malicious} malicious and {suspicious} suspicious)."
    )


def build_clean_description(
    usable_engine_count: int,
    malwarebazaar_not_found: bool,
) -> str:
    if usable_engine_count > 0 and malwarebazaar_not_found:
        return (
            f"VirusTotal returned usable results from {usable_engine_count} security "
            "engines with no malicious or suspicious detections, and MalwareBazaar "
            "did not contain this hash in its known-malware repository."
        )

    if usable_engine_count > 0:
        return (
            f"VirusTotal returned usable results from {usable_engine_count} security "
            "engines with no malicious or suspicious detections."
        )

    if malwarebazaar_not_found:
        return (
            "MalwareBazaar did not contain this hash in its known-malware repository."
        )

    return "Available reputation providers did not return malicious evidence."


def build_label_summary(labels: list[str]) -> str:
    if not labels:
        return "No detailed detection labels were available."

    preview = ", ".join(labels[:3])

    if len(labels) > 3:
        return f"Example detection labels include: {preview}, and {len(labels) - 3} more."

    return f"Detection labels include: {preview}."


def build_label_quality_summary(
    labels: list[str],
    quality: dict[str, int | str | bool],
) -> str:
    if not labels:
        return "CyberScan could not review detailed label quality because no engine labels were available."

    critical_count = safe_int(quality.get("critical_count", 0))
    high_count = safe_int(quality.get("high_count", 0))
    medium_count = safe_int(quality.get("medium_count", 0))
    generic_count = safe_int(quality.get("generic_count", 0))
    specific_count = safe_int(quality.get("specific_risk_count", 0))

    if critical_count > 0:
        return (
            "Threat-label quality is critical-specific: at least one label points "
            "to ransomware, destructive malware, rootkit, or bootkit-style risk."
        )

    if high_count > 0:
        return (
            f"Threat-label quality is high-specific: {specific_count} label(s) "
            f"contain specific high-risk wording, while {generic_count} label(s) "
            "are generic or ML-style."
        )

    if medium_count > 0:
        return (
            f"Threat-label quality is medium-specific: {specific_count} label(s) "
            "point to PUA, riskware, miner, hacktool, or similar behavior."
        )

    return "Threat-label quality is generic, mixed, or unclear."


def local_evidence_is_low_risk(
    local_risk_score: int,
    local_risk_bucket: str,
) -> bool:
    return (
        local_risk_score < 35
        and local_risk_bucket in {"low", "none", "unknown", ""}
    )


def has_broad_malicious_agreement(
    malicious: int,
    detection_percentage: float,
) -> bool:
    return malicious >= 10 or (malicious >= 5 and detection_percentage >= 15)


def has_meaningful_malicious_agreement(
    malicious: int,
    detection_percentage: float,
    quality: dict[str, int | str | bool],
    local_risk_bucket: str,
) -> bool:
    critical_count = safe_int(quality.get("critical_count", 0))
    high_count = safe_int(quality.get("high_count", 0))
    medium_count = safe_int(quality.get("medium_count", 0))
    specific_count = safe_int(quality.get("specific_risk_count", 0))

    if critical_count > 0:
        return True

    if malicious >= 5 and specific_count >= 1:
        return True

    if malicious >= 3 and detection_percentage >= 7 and high_count >= 1:
        return True

    if malicious >= 4 and medium_count >= 2:
        return True

    if malicious >= 3 and local_risk_bucket == "high":
        return True

    return False


def build_final_verdict(
    local_analysis: dict[str, Any],
    threat_intelligence: dict[str, Any],
) -> dict[str, Any]:
    local_risk_score = safe_int(local_analysis.get("risk_score", 0))
    local_risk_bucket = normalize_key(local_analysis.get("risk_bucket", "low"))
    local_evidence_summary = build_local_evidence_summary(local_analysis)

    malicious, suspicious = get_detection_counts(threat_intelligence)
    detection_count = malicious + suspicious

    usable_engine_count = get_usable_engine_count(threat_intelligence)
    detection_percentage = (
        (detection_count / usable_engine_count) * 100
        if usable_engine_count > 0
        else 0.0
    )

    detection_ratio = get_detection_ratio(
        threat_intelligence=threat_intelligence,
        detection_count=detection_count,
        usable_engine_count=usable_engine_count,
    )

    labels = get_detection_labels(threat_intelligence)
    quality = classify_detection_labels(labels)

    label_quality = str(quality.get("label_quality", LABEL_QUALITY_NONE))
    label_summary = build_label_summary(labels)
    label_quality_summary = build_label_quality_summary(labels, quality)

    primary_threat_type = get_primary_threat_type(
        labels=labels,
        detection_count=detection_count,
    )

    potential_impact = estimate_potential_impact(
        labels=labels,
        detection_count=detection_count,
    )

    provider_agreement = get_provider_agreement_for_detections(
        detection_count=detection_count,
        malicious=malicious,
        detection_percentage=detection_percentage,
    )

    detection_description = build_detection_description(
        detection_count=detection_count,
        malicious=malicious,
        suspicious=suspicious,
        usable_engine_count=usable_engine_count,
    )

    malwarebazaar_malicious_hit = malwarebazaar_is_malicious(threat_intelligence)
    malwarebazaar_not_found = malwarebazaar_is_not_found(threat_intelligence)
    virustotal_clean_report = virustotal_has_clean_report(threat_intelligence)
    available_provider_exists = has_available_provider(threat_intelligence)
    limited_provider_exists = has_limited_provider(threat_intelligence)

    # ---------------------------------------------------------
    # 1. MalwareBazaar known-malware repository hit
    # ---------------------------------------------------------
    if malwarebazaar_malicious_hit:
        confidence = "Medium"
        agreement = PROVIDER_AGREEMENT_MODERATE
        reasoning_prefix = (
            "MalwareBazaar identified this hash as a known malware sample. "
            "This carries stronger weight than one isolated antivirus-engine "
            "detection because it comes from a malware sample repository."
        )

        if virustotal_has_detection_evidence(
            threat_intelligence
        ):
            confidence = "High"
            agreement = PROVIDER_AGREEMENT_STRONG
            reasoning_prefix = (
                "MalwareBazaar identified this hash as a known malware sample, "
                "and VirusTotal also returned malicious or suspicious engine "
                "evidence. Agreement between a malware repository and "
                "multi-engine detections provides strong evidence that this "
                "file is unsafe."
            )

        return create_verdict(
            category=DANGEROUS,
            confidence=confidence,
            potential_impact=potential_impact,
            provider_agreement=agreement,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_MALICIOUS,
            primary_threat_type=primary_threat_type,
            threat_label_quality=label_quality,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                f"{reasoning_prefix} {label_quality_summary} "
                f"{label_summary} {local_evidence_summary}"
            ),
            recommendation=(
                "Do not open this file. Delete or isolate it and verify the "
                "system using a trusted security product."
            ),
        )

    # ---------------------------------------------------------
    # 2. Strong VirusTotal malicious agreement
    # ---------------------------------------------------------
    if has_broad_malicious_agreement(
        malicious=malicious,
        detection_percentage=detection_percentage,
    ):
        return create_verdict(
            category=DANGEROUS,
            confidence="High",
            potential_impact=potential_impact,
            provider_agreement=PROVIDER_AGREEMENT_STRONG,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_MALICIOUS,
            primary_threat_type=primary_threat_type,
            threat_label_quality=label_quality,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                f"{detection_description} Broad malicious agreement provides "
                f"strong evidence that this file is unsafe. {label_quality_summary} "
                f"{label_summary} {local_evidence_summary}"
            ),
            recommendation=(
                "Do not open this file. Delete it or isolate it and verify the "
                "system using a trusted security product."
            ),
        )

    # ---------------------------------------------------------
    # 3. Critical threat label even with limited detections
    # ---------------------------------------------------------
    if safe_int(quality.get("critical_count", 0)) > 0:
        confidence = "Medium" if detection_count >= 2 else "Low"

        return create_verdict(
            category=DANGEROUS,
            confidence=confidence,
            potential_impact=POTENTIAL_IMPACT_CRITICAL,
            provider_agreement=provider_agreement,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_MALICIOUS,
            primary_threat_type=primary_threat_type,
            threat_label_quality=label_quality,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                f"{detection_description} At least one label suggests a "
                "critical-impact threat type, so CyberScan raises the final "
                f"decision to Dangerous while keeping confidence limited. "
                f"{label_quality_summary} {label_summary} {local_evidence_summary}"
            ),
            recommendation=(
                "Do not execute this file. Isolate it and verify it using "
                "additional trusted security providers before taking any risk."
            ),
        )

    # ---------------------------------------------------------
    # 4. Meaningful but not broad malicious agreement
    # ---------------------------------------------------------
    if has_meaningful_malicious_agreement(
        malicious=malicious,
        detection_percentage=detection_percentage,
        quality=quality,
        local_risk_bucket=local_risk_bucket,
    ):
        return create_verdict(
            category=DANGEROUS,
            confidence="Medium",
            potential_impact=potential_impact,
            provider_agreement=provider_agreement,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_MALICIOUS,
            primary_threat_type=primary_threat_type,
            threat_label_quality=label_quality,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                f"{detection_description} Multiple malicious detections plus "
                "threat-label quality provide meaningful evidence of risk, but "
                "agreement is not broad enough for high confidence. "
                f"{label_quality_summary} {label_summary} {local_evidence_summary}"
            ),
            recommendation=(
                "Do not open this file. Isolate or delete it and verify it using "
                "another trusted security product."
            ),
        )

    # ---------------------------------------------------------
    # 5. Limited multi-engine detection
    # ---------------------------------------------------------
    if detection_count >= 2:
        confidence = "Medium"

        if (
            bool(quality.get("mostly_generic"))
            and detection_percentage < 10
            and local_risk_bucket == "low"
        ):
            confidence = "Low"

        return create_verdict(
            category=SUSPICIOUS,
            confidence=confidence,
            potential_impact=potential_impact,
            provider_agreement=provider_agreement,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_SUSPICIOUS,
            primary_threat_type=primary_threat_type,
            threat_label_quality=label_quality,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                f"{detection_description} The detections are concerning, but "
                "agreement and label quality are not strong enough to classify "
                f"the file as confirmed dangerous. {label_quality_summary} "
                f"{label_summary} {local_evidence_summary}"
            ),
            recommendation=(
                "Do not open this file unless its source and purpose are fully "
                "trusted. Verify it using another security product."
            ),
        )

    # ---------------------------------------------------------
    # 6. One isolated detection
    # ---------------------------------------------------------
    if detection_count == 1:
        confidence = "Medium" if local_risk_bucket in {"medium", "high"} else "Low"

        return create_verdict(
            category=SUSPICIOUS,
            confidence=confidence,
            potential_impact=potential_impact,
            provider_agreement=PROVIDER_AGREEMENT_WEAK,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_SUSPICIOUS,
            primary_threat_type=primary_threat_type,
            threat_label_quality=label_quality,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                f"{detection_description} This is an isolated detection, which "
                "may represent either an early warning or a false positive. "
                "CyberScan therefore does not classify the file as confirmed "
                f"dangerous. {label_quality_summary} {label_summary} "
                f"{local_evidence_summary}"
            ),
            recommendation=(
                "Avoid opening the file until its source has been verified and "
                "it has been checked using another trusted security product."
            ),
        )

    # ---------------------------------------------------------
    # 7. Local high-risk evidence without provider detections
    # ---------------------------------------------------------
    if local_risk_score >= 70 or local_risk_bucket == "high":
        return create_verdict(
            category=SUSPICIOUS,
            confidence="Medium",
            potential_impact=POTENTIAL_IMPACT_UNKNOWN,
            provider_agreement=PROVIDER_AGREEMENT_INSUFFICIENT,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_SUSPICIOUS,
            primary_threat_type=PRIMARY_THREAT_UNKNOWN,
            threat_label_quality=LABEL_QUALITY_NONE,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                "Local analysis found high-risk indicators, although reputation "
                f"checks did not confirm malicious detections. {local_evidence_summary}"
            ),
            recommendation=(
                "Do not open the file until it has been reviewed or verified "
                "using another trusted security tool."
            ),
        )

    # ---------------------------------------------------------
    # 8. Local medium-risk evidence without provider detections
    # ---------------------------------------------------------
    if local_risk_score >= 35 or local_risk_bucket == "medium":
        return create_verdict(
            category=SUSPICIOUS,
            confidence="Low",
            potential_impact=POTENTIAL_IMPACT_UNKNOWN,
            provider_agreement=PROVIDER_AGREEMENT_INSUFFICIENT,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_SUSPICIOUS,
            primary_threat_type=PRIMARY_THREAT_UNKNOWN,
            threat_label_quality=LABEL_QUALITY_NONE,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                "Local analysis found risk indicators, but reputation checks did "
                f"not confirm the file as malicious. {local_evidence_summary}"
            ),
            recommendation=(
                "Open this file only when its source and purpose are fully trusted."
            ),
        )

    # ---------------------------------------------------------
    # 9. No known threat evidence from available providers
    # ---------------------------------------------------------
    if (
        detection_count == 0
        and virustotal_clean_report
        and local_evidence_is_low_risk(
            local_risk_score=local_risk_score,
            local_risk_bucket=local_risk_bucket,
        )
    ):
        clean_provider_agreement = get_provider_agreement_for_clean_result(
            usable_engine_count=usable_engine_count,
            malwarebazaar_not_found=malwarebazaar_not_found,
        )

        clean_potential_impact = estimate_potential_impact(
            labels=[],
            detection_count=0,
            is_clean_result=True,
        )

        clean_primary_threat_type = get_primary_threat_type(
            labels=[],
            detection_count=0,
            is_clean_result=True,
        )

        clean_description = build_clean_description(
            usable_engine_count=usable_engine_count,
            malwarebazaar_not_found=malwarebazaar_not_found,
        )

        confidence = "Medium" if usable_engine_count >= 15 else "Low"

        return create_verdict(
            category=NO_THREATS_DETECTED,
            confidence=confidence,
            potential_impact=clean_potential_impact,
            provider_agreement=clean_provider_agreement,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_CLEAN,
            primary_threat_type=clean_primary_threat_type,
            threat_label_quality=LABEL_QUALITY_NONE,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                f"{clean_description} This means the currently available provider "
                "evidence did not identify known malicious activity. It is not a "
                "guarantee of safety, especially because Quick Scan does not "
                f"detonate the file. {local_evidence_summary}"
            ),
            recommendation=(
                "No known threat indicators were confirmed by the available Quick "
                "Scan evidence. Only open the file if it came from a trusted source."
            ),
        )

    # ---------------------------------------------------------
    # 10. Providers available, but not enough to call clean
    # ---------------------------------------------------------
    if available_provider_exists:
        return create_verdict(
            category=INCONCLUSIVE,
            confidence="Low",
            potential_impact=POTENTIAL_IMPACT_UNKNOWN,
            provider_agreement=PROVIDER_AGREEMENT_INSUFFICIENT,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_NOT_ENOUGH_DATA,
            primary_threat_type=PRIMARY_THREAT_UNKNOWN,
            threat_label_quality=LABEL_QUALITY_NONE,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                "Reputation providers returned some usable evidence, but not "
                "enough to confidently classify the file as clean or unsafe. "
                f"{local_evidence_summary}"
            ),
            recommendation=(
                "Verify this file using another trusted security product before "
                "opening it."
            ),
        )

    # ---------------------------------------------------------
    # 11. Provider unavailable / rate limited / auth error
    # ---------------------------------------------------------
    if limited_provider_exists:
        return create_verdict(
            category=INCONCLUSIVE,
            confidence="Low",
            potential_impact=POTENTIAL_IMPACT_UNKNOWN,
            provider_agreement=PROVIDER_AGREEMENT_INSUFFICIENT,
            detection_ratio=detection_ratio,
            threat_assessment=THREAT_ASSESSMENT_NOT_ENOUGH_DATA,
            primary_threat_type=PRIMARY_THREAT_UNKNOWN,
            threat_label_quality=LABEL_QUALITY_NONE,
            detection_count=detection_count,
            malicious_count=malicious,
            suspicious_count=suspicious,
            usable_engine_count=usable_engine_count,
            detection_percentage=detection_percentage,
            reasoning=(
                "One or more reputation providers were unavailable, rate limited, "
                "or rejected authentication, so the decision is based only on "
                f"partial evidence. {local_evidence_summary}"
            ),
            recommendation=(
                "Try scanning again later or verify this file using another "
                "trusted security product."
            ),
        )

    # ---------------------------------------------------------
    # 12. No usable intelligence
    # ---------------------------------------------------------
    return create_verdict(
        category=INCONCLUSIVE,
        confidence="Low",
        potential_impact=POTENTIAL_IMPACT_UNKNOWN,
        provider_agreement=PROVIDER_AGREEMENT_INSUFFICIENT,
        detection_ratio=detection_ratio,
        threat_assessment=THREAT_ASSESSMENT_NOT_ENOUGH_DATA,
        primary_threat_type=PRIMARY_THREAT_UNKNOWN,
        threat_label_quality=LABEL_QUALITY_NONE,
        detection_count=detection_count,
        malicious_count=malicious,
        suspicious_count=suspicious,
        usable_engine_count=usable_engine_count,
        detection_percentage=detection_percentage,
        reasoning=(
            "CyberScan could not collect enough usable reputation evidence to "
            f"make a confident decision. {local_evidence_summary}"
        ),
        recommendation=(
            "Verify this file using another trusted security product before opening it."
        ),
    )
