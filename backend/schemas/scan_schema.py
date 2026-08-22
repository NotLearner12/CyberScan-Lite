from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class FlexibleSchema(BaseModel):
    """
    Temporary base schema.

    extra = "allow" prevents the frontend from breaking while we
    slowly tighten the API contract during backend renovation.
    """

    model_config = ConfigDict(
        extra="allow",
    )


class HashResult(BaseModel):
    md5: str
    sha1: str
    sha256: str


class LocalAnalysisResult(FlexibleSchema):
    extension: str
    detected_type: str
    risk_score: int
    risk_bucket: str
    findings: list[str] = Field(default_factory=list)


class ThreatIntelligenceResult(FlexibleSchema):
    status: str
    source: str | None = None
    checked_at: str | None = None
    detection_ratio: str | None = None
    assessment: str | None = None

    stats: dict[str, Any] | None = None
    flagged_engines: list[dict[str, Any]] = Field(
        default_factory=list,
    )

    usable_engine_count: int | None = None
    unavailable_engine_count: int | None = None
    flagged_engine_count: int | None = None
    message: str | None = None


class FinalVerdictResult(FlexibleSchema):
    category: str
    confidence: str
    reasoning: str
    recommendation: str

    detection_ratio: str | None = None
    threat_assessment: str | None = None
    potential_impact: str | None = None
    provider_agreement: str | None = None


class ScanResponse(FlexibleSchema):
    message: str
    scan_id: int
    file_name: str
    file_size: int
    mime_type: str
    started_at: str | None = None
    completed_at: str | None = None
    scan_status: str | None = None

    hashes: HashResult
    local_analysis: LocalAnalysisResult
    threat_intelligence: ThreatIntelligenceResult
    final_verdict: FinalVerdictResult


class QuickScanHashReputationRequest(BaseModel):
    """One manually supplied SHA-256 digest for the Quick Scan workflow."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    sha256: str
