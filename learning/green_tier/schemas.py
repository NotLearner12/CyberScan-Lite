"""Pydantic request and response models for the exercise API."""

from pydantic import BaseModel, Field


class HashResult(BaseModel):
    """The three file fingerprints used by CyberScan-Lite."""

    md5: str
    sha1: str
    sha256: str


class HashRequest(BaseModel):
    """Request body for hashing text without uploading a file yet."""

    text: str = Field(..., min_length=1, max_length=1_000_000)


class HashResponse(BaseModel):
    message: str
    input_length: int
    hashes: HashResult


class HealthResponse(BaseModel):
    status: str
    environment: str
    components: dict[str, str]

