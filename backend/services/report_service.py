from dataclasses import dataclass
import json
from functools import lru_cache
from html import escape
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from core.config import settings
from core.terminology import (
    format_final_verdict,
    format_provider_agreement,
    format_provider_assessment,
    format_provider_status,
)


REPORTS_DIRECTORY = settings.reports_directory
REPORT_STORAGE_BACKEND = settings.report_storage_backend


@dataclass(frozen=True)
class StoredReport:
    """A private report stored outside the backend's local filesystem."""

    key: str


class ReportStorageError(RuntimeError):
    """Raised when durable report storage is unavailable or misconfigured."""


if REPORT_STORAGE_BACKEND not in {"local", "s3"}:
    raise ValueError("REPORT_STORAGE_BACKEND must be 'local' or 's3'.")
if REPORT_STORAGE_BACKEND == "s3" and not settings.reports_s3_bucket:
    raise ValueError("REPORTS_S3_BUCKET is required when S3 report storage is enabled.")


@lru_cache(maxsize=1)
def _object_storage_client():
    import boto3
    from botocore.config import Config

    return boto3.client(
        "s3",
        endpoint_url=settings.reports_s3_endpoint_url,
        region_name=settings.reports_s3_region,
        aws_access_key_id=settings.reports_s3_access_key_id,
        aws_secret_access_key=settings.reports_s3_secret_access_key,
        config=Config(
            connect_timeout=5,
            read_timeout=30,
            retries={"max_attempts": 2, "mode": "standard"},
        ),
    )


def _report_object_key(scan: dict[str, Any]) -> str:
    user_id = scan.get("user_id")
    if user_id is None:
        raise ReportStorageError("A report must have an account owner before storage.")

    prefix = settings.reports_s3_prefix.strip("/")
    if any(part in {".", ".."} for part in prefix.split("/")):
        raise ReportStorageError("REPORTS_S3_PREFIX contains an invalid path segment.")
    report_name = f"cyberscan-report-{int(scan['id'])}.pdf"
    owner_path = f"{int(user_id)}/{report_name}"
    return f"{prefix}/{owner_path}" if prefix else owner_path


def open_stored_report(key: str):
    try:
        response = _object_storage_client().get_object(
            Bucket=settings.reports_s3_bucket,
            Key=key,
        )
        return response["Body"]
    except Exception as error:
        raise ReportStorageError("The stored report is currently unavailable.") from error


def iter_stored_report(body):
    """Yield a private object in bounded chunks and always close its stream."""
    try:
        while True:
            chunk = body.read(64 * 1024)
            if not chunk:
                break
            yield chunk
    finally:
        body.close()

# Presentation aliases retained for local report styling compatibility.  The
# verdict service continues to store the legacy machine value internally.
NO_THREATS_DETECTED = "No Known Threats Detected"
SUSPICIOUS = "Suspicious"
DANGEROUS = "Dangerous"
INCONCLUSIVE = "Inconclusive"


def safe_text(
    value: Any,
) -> str:
    if value is None:
        return "Not recorded"

    return escape(
        str(value)
    )


def safe_list(
    value: Any,
) -> list[Any]:
    if isinstance(
        value,
        list,
    ):
        return value

    return []


def safe_dict(
    value: Any,
) -> dict[str, Any]:
    if isinstance(
        value,
        dict,
    ):
        return value

    return {}


def parse_json_if_needed(
    value: Any,
) -> Any:
    if isinstance(
        value,
        (
            dict,
            list,
        ),
    ):
        return value

    if not isinstance(
        value,
        str,
    ):
        return value

    cleaned_value = value.strip()

    if not cleaned_value:
        return value

    try:
        return json.loads(
            cleaned_value,
        )

    except json.JSONDecodeError:
        return value


def normalize_verdict(
    verdict: str | None,
) -> str:
    return format_final_verdict(verdict)


def get_verdict_color(
    verdict: str,
):
    normalized_verdict = normalize_verdict(
        verdict
    )

    if normalized_verdict == NO_THREATS_DETECTED:
        return colors.HexColor("#16A34A")

    if normalized_verdict == SUSPICIOUS:
        return colors.HexColor("#D97706")

    if normalized_verdict == DANGEROUS:
        return colors.HexColor("#DC2626")

    if normalized_verdict == INCONCLUSIVE:
        return colors.HexColor("#64748B")

    return colors.HexColor("#64748B")


def get_fallback_recommendation(
    verdict: str | None,
) -> str:
    normalized_verdict = normalize_verdict(
        verdict
    )

    if normalized_verdict == NO_THREATS_DETECTED:
        return (
            "No immediate threat indicators were confirmed. "
            "Only open the file if it came from a trusted source."
        )

    if normalized_verdict == SUSPICIOUS:
        return (
            "Handle this file with caution. Do not execute or open it casually. "
            "Verify the file source and scan it with another trusted security product."
        )

    if normalized_verdict == DANGEROUS:
        return (
            "Do not open this file. Isolate or delete it and verify it using another "
            "trusted security product."
        )

    if normalized_verdict == INCONCLUSIVE:
        return (
            "CyberScan could not collect enough evidence to make a confident decision. "
            "Treat the file as untrusted until more evidence is available."
        )

    return "Re-scan the file to generate a complete CyberScan report."


def get_fallback_assessment(
    scan: dict[str, Any],
) -> str:
    if scan.get("scan_type") == "hash_reputation":
        return (
            "This hash reputation check did not include local file analysis. "
            "The assessment reflects only the available provider evidence."
        )

    verdict = normalize_verdict(
        scan.get("final_verdict")
    )

    local_bucket = scan.get(
        "local_risk_bucket",
        "Not recorded",
    )

    threat_status = scan.get(
        "vt_status",
        scan.get(
            "threat_intel_status",
            "Not recorded",
        ),
    )

    if verdict == NO_THREATS_DETECTED:
        return (
            "CyberScan did not confirm immediate threat indicators during this scan. "
            f"The local risk bucket was recorded as '{local_bucket}', and the "
            f"threat-intelligence status was recorded as '{threat_status}'. This does not "
            "guarantee that the file is safe, but no confirmed threat was found in the "
            "available evidence."
        )

    if verdict == SUSPICIOUS:
        return (
            "CyberScan identified indicators that require caution. The file should not "
            "be trusted purely based on its name, extension, or source. Additional "
            "verification is recommended before opening it."
        )

    if verdict == DANGEROUS:
        return (
            "CyberScan classified this file as dangerous based on the available scan "
            "evidence. The safest action is to avoid opening it and preserve the scan "
            "details for review."
        )

    if verdict == INCONCLUSIVE:
        return (
            "CyberScan could not confidently classify this file. Inconclusive does not "
            "mean safe. It means the available evidence was not enough to produce a "
            "strong conclusion."
        )

    return (
        "This scan does not contain enough structured verdict information. "
        "Re-scanning the file is recommended."
    )


def get_report_reasoning(
    scan: dict[str, Any],
) -> str:
    reasoning = scan.get(
        "reasoning"
    )

    if isinstance(
        reasoning,
        str,
    ) and reasoning.strip():
        return reasoning.strip()

    final_reasoning = scan.get(
        "final_reasoning"
    )

    if isinstance(
        final_reasoning,
        str,
    ) and final_reasoning.strip():
        return final_reasoning.strip()

    final_verdict_details = safe_dict(
        parse_json_if_needed(
            scan.get(
                "final_verdict_details"
            )
        )
    )

    verdict_reasoning = final_verdict_details.get(
        "reasoning"
    )

    if isinstance(
        verdict_reasoning,
        str,
    ) and verdict_reasoning.strip():
        return verdict_reasoning.strip()

    return get_fallback_assessment(
        scan
    )


def get_report_recommendation(
    scan: dict[str, Any],
) -> str:
    recommendation = scan.get(
        "recommendation"
    )

    if isinstance(
        recommendation,
        str,
    ) and recommendation.strip():
        return recommendation.strip()

    final_recommendation = scan.get(
        "final_recommendation"
    )

    if isinstance(
        final_recommendation,
        str,
    ) and final_recommendation.strip():
        return final_recommendation.strip()

    final_verdict_details = safe_dict(
        parse_json_if_needed(
            scan.get(
                "final_verdict_details"
            )
        )
    )

    verdict_recommendation = final_verdict_details.get(
        "recommendation"
    )

    if isinstance(
        verdict_recommendation,
        str,
    ) and verdict_recommendation.strip():
        return verdict_recommendation.strip()

    return get_fallback_recommendation(
        scan.get("final_verdict")
    )


def get_threat_intelligence_payload(
    scan: dict[str, Any],
) -> dict[str, Any]:
    threat_intelligence = parse_json_if_needed(
        scan.get(
            "threat_intelligence"
        )
    )

    if isinstance(
        threat_intelligence,
        dict,
    ):
        return threat_intelligence

    threat_intelligence_json = parse_json_if_needed(
        scan.get(
            "threat_intelligence_json"
        )
    )

    if isinstance(
        threat_intelligence_json,
        dict,
    ):
        return threat_intelligence_json

    return {
        "status": scan.get(
            "vt_status",
            scan.get(
                "threat_intel_status",
            ),
        ),
        "source": scan.get(
            "source",
        ),
        "checked_at": scan.get(
            "checked_at",
        ),
        "detection_ratio": scan.get(
            "detection_ratio",
        ),
        "assessment": scan.get(
            "threat_assessment",
        ),
        "stats": scan.get(
            "stats",
        ),
        "flagged_engines": scan.get(
            "flagged_engines",
            [],
        ),
        "provider_results": scan.get(
            "provider_results",
            [],
        ),
        "provider_summary": scan.get(
            "provider_summary",
            {},
        ),
        "providers_checked": scan.get(
            "providers_checked",
            [],
        ),
    }


def get_provider_results(
    scan: dict[str, Any],
) -> list[dict[str, Any]]:
    threat_intelligence = get_threat_intelligence_payload(
        scan
    )

    provider_results = parse_json_if_needed(
        threat_intelligence.get(
            "provider_results",
            [],
        )
    )

    if isinstance(
        provider_results,
        list,
    ):
        cleaned_provider_results: list[dict[str, Any]] = []

        for provider_result in provider_results:
            if isinstance(
                provider_result,
                dict,
            ):
                cleaned_provider_results.append(
                    provider_result,
                )

        if cleaned_provider_results:
            return cleaned_provider_results

    fallback_provider_name = "Threat Intelligence"

    vt_status = threat_intelligence.get(
        "status",
    )

    if vt_status is None:
        vt_status = scan.get(
            "vt_status",
        )

    return [
        {
            "provider_key": "legacy",
            "provider_name": fallback_provider_name,
            "status": vt_status,
            "assessment": threat_intelligence.get(
                "assessment",
            ),
            "detection_ratio": threat_intelligence.get(
                "detection_ratio",
            ),
            "source": threat_intelligence.get(
                "source",
            ),
            "checked_at": threat_intelligence.get(
                "checked_at",
            ),
            "message": threat_intelligence.get(
                "message",
            ),
        }
    ]


def get_flagged_engines(
    scan: dict[str, Any],
) -> list[dict[str, Any]]:
    threat_intelligence = get_threat_intelligence_payload(
        scan
    )

    flagged_engines = parse_json_if_needed(
        threat_intelligence.get(
            "flagged_engines",
            [],
        )
    )

    if isinstance(
        flagged_engines,
        list,
    ):
        return [
            engine
            for engine in flagged_engines
            if isinstance(
                engine,
                dict,
            )
        ]

    return []


def get_engine_statistics(
    scan: dict[str, Any],
) -> dict[str, Any]:
    threat_intelligence = get_threat_intelligence_payload(
        scan
    )

    stats = parse_json_if_needed(
        threat_intelligence.get(
            "stats",
            {},
        )
    )

    if isinstance(
        stats,
        dict,
    ):
        return stats

    return {}


def create_key_value_table(
    data: list[list[Any]],
    text_style: ParagraphStyle,
    first_column_width: int = 150,
):
    table_data: list[list[Any]] = []

    for key, value in data:
        table_data.append(
            [
                Paragraph(
                    safe_text(key),
                    text_style,
                ),
                Paragraph(
                    safe_text(value),
                    text_style,
                ),
            ]
        )

    table = Table(
        table_data,
        colWidths=[
            first_column_width,
            330,
        ],
    )

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
                ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#F8FAFC")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#111827")),
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
            ]
        )
    )

    return table


def create_provider_matrix_table(
    provider_results: list[dict[str, Any]],
    text_style: ParagraphStyle,
):
    table_data: list[list[Any]] = [
        [
            Paragraph(
                safe_text("Provider"),
                text_style,
            ),
            Paragraph(
                safe_text("Status"),
                text_style,
            ),
            Paragraph(
                safe_text("Assessment"),
                text_style,
            ),
            Paragraph(
                safe_text("Detection Ratio"),
                text_style,
            ),
            Paragraph(
                safe_text("Source"),
                text_style,
            ),
        ]
    ]

    for provider_result in provider_results:
        table_data.append(
            [
                Paragraph(
                    safe_text(
                        provider_result.get(
                            "provider_name",
                            provider_result.get(
                                "provider_key",
                                "Provider unavailable",
                            ),
                        )
                    ),
                    text_style,
                ),
                Paragraph(
                    safe_text(
                        format_provider_status(
                            provider_result.get("status"),
                            provider_result,
                        )
                    ),
                    text_style,
                ),
                Paragraph(
                    safe_text(
                        format_provider_assessment(
                            provider_result.get("assessment"),
                            provider_result.get("status"),
                        )
                    ),
                    text_style,
                ),
                Paragraph(
                    safe_text(
                        provider_result.get(
                            "detection_ratio",
                        )
                    ),
                    text_style,
                ),
                Paragraph(
                    safe_text(
                        provider_result.get(
                            "source",
                        )
                    ),
                    text_style,
                ),
            ]
        )

    table = Table(
        table_data,
        colWidths=[
            115,
            80,
            95,
            95,
            70,
        ],
    )

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#020617")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
                ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#111827")),
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ]
        )
    )

    return table


def create_flagged_engines_table(
    flagged_engines: list[dict[str, Any]],
    text_style: ParagraphStyle,
):
    table_data: list[list[Any]] = [
        [
            Paragraph(
                safe_text("Provider"),
                text_style,
            ),
            Paragraph(
                safe_text("Engine"),
                text_style,
            ),
            Paragraph(
                safe_text("Category"),
                text_style,
            ),
            Paragraph(
                safe_text("Label"),
                text_style,
            ),
        ]
    ]

    for engine in flagged_engines[:20]:
        table_data.append(
            [
                Paragraph(
                    safe_text(
                        engine.get(
                            "provider_name",
                            engine.get(
                                "provider_key",
                                "Provider unavailable",
                            ),
                        )
                    ),
                    text_style,
                ),
                Paragraph(
                    safe_text(
                        engine.get(
                            "engine_name",
                        ) or "Unidentified engine"
                    ),
                    text_style,
                ),
                Paragraph(
                    safe_text(
                        format_provider_assessment(
                            engine.get("category"),
                        )
                    ),
                    text_style,
                ),
                Paragraph(
                    safe_text(
                        engine.get(
                            "result",
                        )
                    ),
                    text_style,
                ),
            ]
        )

    table = Table(
        table_data,
        colWidths=[
            90,
            110,
            75,
            180,
        ],
    )

    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7F1D1D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#FEF2F2")),
                ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#111827")),
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#FCA5A5")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ]
        )
    )

    return table


def create_scan_report(
    scan: dict[str, Any],
) -> Path | StoredReport:
    REPORTS_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    report_path = (
        REPORTS_DIRECTORY
        / f"cyberscan-report-{scan['id']}.pdf"
    )

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=A4,
        rightMargin=42,
        leftMargin=42,
        topMargin=36,
        bottomMargin=36,
    )

    styles = getSampleStyleSheet()
    is_hash_scan = scan.get("scan_type") == "hash_reputation"

    title_style = ParagraphStyle(
        "InvestigationTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )

    subtitle_style = ParagraphStyle(
        "InvestigationSubtitle",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=13,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#475569"),
        spaceAfter=18,
    )

    section_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=14,
        spaceAfter=8,
    )

    body_style = ParagraphStyle(
        "InvestigationBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#111827"),
    )

    table_text_style = ParagraphStyle(
        "TableText",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#111827"),
    )

    small_style = ParagraphStyle(
        "SmallText",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#475569"),
    )

    threat_intelligence = get_threat_intelligence_payload(
        scan
    )

    provider_results = get_provider_results(
        scan
    )

    flagged_engines = get_flagged_engines(
        scan
    )

    engine_statistics = get_engine_statistics(
        scan
    )

    story = []

    story.append(
        Paragraph(
            "CYBERSCAN LITE",
            title_style,
        )
    )

    story.append(
        Paragraph(
            "SHA-256 HASH REPUTATION REPORT"
            if is_hash_scan
            else "QUICK SCAN REPORT",
            subtitle_style,
        )
    )

    verdict = normalize_verdict(
        scan.get("final_verdict")
    )

    verdict_color = get_verdict_color(
        verdict
    )

    verdict_banner = Table(
        [
            [
                "FINAL VERDICT",
                verdict.upper(),
            ],
            [
                "CASE ID",
                f"CS-{scan['id']:06d}",
            ],
        ],
        colWidths=[
            150,
            330,
        ],
    )

    verdict_banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#020617")),
                ("BACKGROUND", (1, 0), (1, 0), verdict_color),
                ("BACKGROUND", (1, 1), (1, 1), colors.HexColor("#E2E8F0")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
                ("TEXTCOLOR", (1, 0), (1, 0), colors.white),
                ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor("#111827")),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 12),
                ("GRID", (0, 0), (-1, -1), 0.7, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )

    story.append(
        verdict_banner
    )

    story.append(
        Spacer(
            1,
            16,
        )
    )

    story.append(
        Paragraph(
            "1. Scan Summary",
            section_style,
        )
    )

    summary_data = [
        [
            "Scan Type",
            "SHA-256 Reputation Check" if is_hash_scan else "File Quick Scan",
        ],
        [
            "File Name" if not is_hash_scan else "Hash Label",
            scan.get("file_name") if not is_hash_scan else "SHA-256 Hash Check",
        ],
        [
            "Scanned At",
            scan.get("scanned_at"),
        ],
        [
            "Started At",
            scan.get("started_at"),
        ],
        [
            "Completed At",
            scan.get("completed_at"),
        ],
        [
            "Execution Status",
            scan.get("scan_status"),
        ],
        [
            "Threat Intel Status",
            format_provider_status(
                threat_intelligence.get(
                    "status",
                    scan.get("vt_status"),
                ),
                threat_intelligence,
            ),
        ],
        [
            "Final Verdict",
            verdict,
        ],
        [
            "Confidence",
            scan.get("confidence", "Not stored in current database"),
        ],
        [
            "Potential Impact",
            scan.get("potential_impact", "Not stored in current database"),
        ],
        [
            "Provider Agreement",
            format_provider_agreement(
                scan.get("provider_agreement"),
                assessment=scan.get("threat_assessment"),
                verdict=scan.get("final_verdict"),
            ),
        ],
        [
            "Detection Ratio",
            threat_intelligence.get(
                "detection_ratio",
                scan.get("detection_ratio"),
            ),
        ],
        [
            "Providers Checked",
            ", ".join(
                str(
                    provider.get(
                        "provider_name",
                        provider.get("provider_key", "Provider unavailable"),
                    )
                )
                for provider in provider_results
            ),
        ],
    ]

    if is_hash_scan:
        summary_data.extend(
            [
                ["SHA-256", scan.get("sha256")],
                [
                    "Local File Analysis",
                    "Not performed (hash-only reputation check)",
                ],
            ]
        )
    else:
        summary_data.extend(
            [
                ["Local Risk Bucket", scan.get("local_risk_bucket")],
                ["Local Risk Score", scan.get("local_risk_score")],
            ]
        )

    story.append(
        create_key_value_table(
            data=summary_data,
            text_style=table_text_style,
        )
    )

    story.append(
        Spacer(
            1,
            12,
        )
    )

    story.append(
        Paragraph(
            "2. Evidence Fingerprint",
            section_style,
        )
    )

    fingerprint_data = [["SHA-256", scan.get("sha256")]]

    if not is_hash_scan:
        fingerprint_data.extend(
            [
                ["File Size", f"{scan.get('file_size')} bytes"],
                ["MIME Type", scan.get("mime_type")],
                ["Claimed Extension", scan.get("extension")],
                ["Detected Type", scan.get("detected_type")],
            ]
        )

    if scan.get("md5"):
        fingerprint_data.insert(
            0,
            [
                "MD5",
                scan.get("md5"),
            ],
        )

    if scan.get("sha1"):
        fingerprint_data.insert(
            1,
            [
                "SHA-1",
                scan.get("sha1"),
            ],
        )

    story.append(
        create_key_value_table(
            data=fingerprint_data,
            text_style=table_text_style,
        )
    )

    story.append(
        Spacer(
            1,
            12,
        )
    )

    story.append(
        Paragraph(
            "3. Local Analysis Findings",
            section_style,
        )
    )

    if is_hash_scan:
        story.append(
            Paragraph(
                "Hash reputation check — no local file analysis was performed.",
                body_style,
            )
        )
    else:
        findings = safe_list(scan.get("local_findings", []))

        if findings:
            for finding in findings:
                story.append(
                    Paragraph(
                        f"• {safe_text(finding)}",
                        body_style,
                    )
                )
                story.append(Spacer(1, 5))
        else:
            story.append(
                Paragraph(
                    "No local findings were recorded.",
                    body_style,
                )
            )

    story.append(
        Spacer(
            1,
            10,
        )
    )

    story.append(
        Paragraph(
            "4. Provider Evidence Matrix",
            section_style,
        )
    )

    story.append(
        create_provider_matrix_table(
            provider_results=provider_results,
            text_style=table_text_style,
        )
    )

    story.append(
        Spacer(
            1,
            12,
        )
    )

    story.append(
        Paragraph(
            "5. Engine Statistics",
            section_style,
        )
    )

    if engine_statistics:
        engine_statistics_data = [
            [
                key,
                value,
            ]
            for key, value in engine_statistics.items()
        ]

        story.append(
            create_key_value_table(
                data=engine_statistics_data,
                text_style=table_text_style,
            )
        )

    else:
        story.append(
            Paragraph(
                "No engine statistics were recorded.",
                body_style,
            )
        )

    story.append(
        Spacer(
            1,
            12,
        )
    )

    story.append(
        Paragraph(
            "6. Flagged Security Engines",
            section_style,
        )
    )

    if flagged_engines:
        story.append(
            create_flagged_engines_table(
                flagged_engines=flagged_engines,
                text_style=table_text_style,
            )
        )

        if len(flagged_engines) > 20:
            story.append(
                Spacer(
                    1,
                    6,
                )
            )
            story.append(
                Paragraph(
                    f"Only the first 20 flagged engines are shown out of {len(flagged_engines)}.",
                    small_style,
                )
            )

    else:
        story.append(
                Paragraph(
                    "No security engines or providers flagged this hash."
                    if is_hash_scan
                    else "No security engines or providers flagged this file.",
                    body_style,
                )
        )

    story.append(
        Spacer(
            1,
            12,
        )
    )

    story.append(
        Paragraph(
            "7. Verdict Reasoning",
            section_style,
        )
    )

    story.append(
        Paragraph(
            safe_text(
                get_report_reasoning(
                    scan
                )
            ),
            body_style,
        )
    )

    story.append(
        Spacer(
            1,
            12,
        )
    )

    story.append(
        Paragraph(
            "8. Recommended Action",
            section_style,
        )
    )

    story.append(
        Paragraph(
            safe_text(
                get_report_recommendation(
                    scan
                )
            ),
            body_style,
        )
    )

    story.append(
        Spacer(
            1,
            12,
        )
    )

    story.append(
        Paragraph(
            "9. Report Notes",
            section_style,
        )
    )

    notes = (
        "This report is a SHA-256 hash reputation check generated by CyberScan Lite. "
        "Hash reputation check — no local file analysis was performed. It is based "
        "only on available threat-intelligence provider results. This report is not "
        "a legal forensic certificate and does not guarantee that a hash is safe or unsafe."
        if is_hash_scan
        else (
            "This report is a Quick Scan summary generated by CyberScan Lite. "
            "It is based on local inspection, file hashing, extension/signature checks, "
            "stored scan history, and available threat-intelligence provider results. "
            "This report is not a legal forensic certificate and does not guarantee "
            "that a file is safe or unsafe."
        )
    )

    story.append(
        Paragraph(
            notes,
            small_style,
        )
    )

    document.build(story)

    if REPORT_STORAGE_BACKEND == "s3":
        object_key = _report_object_key(scan)
        try:
            _object_storage_client().upload_file(
                str(report_path),
                settings.reports_s3_bucket,
                object_key,
                ExtraArgs={"ContentType": "application/pdf"},
            )
        except Exception as error:
            try:
                report_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise ReportStorageError(
                "The report could not be saved to durable storage."
            ) from error
        try:
            report_path.unlink(missing_ok=True)
        except OSError:
            pass
        return StoredReport(object_key)

    return report_path
