import os
from datetime import datetime, timezone
from typing import Any

import requests
from dotenv import load_dotenv


load_dotenv()


CIRCL_HASHLOOKUP_BASE_URL = (
    os.getenv("CIRCL_HASHLOOKUP_BASE_URL")
    or ""
).rstrip("/")

# Cache consumers use this marker to distinguish parser-aware CIRCL evidence
# from found records saved before KnownMalicious context was normalized.
CIRCL_NORMALIZED_EVIDENCE_VERSION = 1


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_enabled() -> bool:
    """Return whether the optional CIRCL Hashlookup provider is configured."""

    return bool(CIRCL_HASHLOOKUP_BASE_URL)


def _empty_result(
    *,
    status: str,
    message: str,
    checked_at: str,
) -> dict[str, Any]:
    return {
        "provider_key": "circl",
        "provider_name": "CIRCL Hashlookup",
        "provider": "circl",
        "status": status,
        "message": message,
        "summary": message,
        "assessment": "unavailable",
        "classification": "not_found" if status == "not_found" else "unknown",
        "found": False if status == "not_found" else None,
        "stats": None,
        "details": {},
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "engines_checked": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": checked_at,
    }


def _hashes_to_lookup(
    *,
    sha256: str | None,
    sha1: str | None,
    md5: str | None,
) -> list[tuple[str, str]]:
    hashes: list[tuple[str, str]] = []

    for algorithm, value in (
        ("sha256", sha256),
        ("sha1", sha1),
        ("md5", md5),
    ):
        if isinstance(value, str) and value.strip():
            hashes.append(
                (
                    algorithm,
                    value.strip(),
                )
            )

    return hashes


def _normalize_field_key(value: Any) -> str:
    """Normalize CIRCL's mixed-case, hyphenated, and colon-delimited keys."""

    return "".join(
        character
        for character in str(value or "").strip().lower()
        if character.isalnum()
    )


def _normalized_fields(data: dict[str, Any]) -> dict[str, Any]:
    return {
        _normalize_field_key(key): value
        for key, value in data.items()
    }


def _field_value(
    fields: dict[str, Any],
    *aliases: str,
) -> Any:
    for alias in aliases:
        normalized_alias = _normalize_field_key(alias)
        if normalized_alias in fields:
            return fields[normalized_alias]

    return None


def _has_non_empty_value(value: Any) -> bool:
    if value is None or value is False:
        return False

    if isinstance(value, str):
        return bool(value.strip())

    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)

    return True


def lookup_file_hash(
    *,
    sha256: str | None = None,
    sha1: str | None = None,
    md5: str | None = None,
) -> dict[str, Any]:
    """Look up available file hashes in CIRCL Hashlookup without uploading."""

    checked_at = _utc_now()

    if not CIRCL_HASHLOOKUP_BASE_URL:
        return _empty_result(
            status="disabled",
            message="CIRCL Hashlookup base URL is missing.",
            checked_at=checked_at,
        )

    hashes = _hashes_to_lookup(
        sha256=sha256,
        sha1=sha1,
        md5=md5,
    )
    if not hashes:
        return _empty_result(
            status="error",
            message="CIRCL Hashlookup did not receive a supported hash.",
            checked_at=checked_at,
        )

    for algorithm, hash_value in hashes:
        try:
            response = requests.get(
                (
                    f"{CIRCL_HASHLOOKUP_BASE_URL}/lookup/"
                    f"{algorithm}/{hash_value}"
                ),
                headers={
                    "accept": "application/json",
                },
                timeout=15,
            )
        except requests.exceptions.Timeout:
            return _empty_result(
                status="unavailable",
                message="CIRCL Hashlookup request timed out.",
                checked_at=checked_at,
            )
        except requests.exceptions.RequestException:
            return _empty_result(
                status="unavailable",
                message="CIRCL Hashlookup request is unavailable.",
                checked_at=checked_at,
            )

        if response.status_code == 404:
            continue

        if response.status_code == 429:
            return _empty_result(
                status="rate_limited",
                message="CIRCL Hashlookup rate limit reached.",
                checked_at=checked_at,
            )

        if response.status_code != 200:
            return _empty_result(
                status="error",
                message=(
                    "CIRCL Hashlookup returned HTTP status "
                    f"{response.status_code}."
                ),
                checked_at=checked_at,
            )

        try:
            data = response.json()
        except ValueError:
            return _empty_result(
                status="error",
                message="CIRCL Hashlookup returned an invalid JSON response.",
                checked_at=checked_at,
            )

        if not isinstance(data, dict):
            return _empty_result(
                status="error",
                message="CIRCL Hashlookup returned an unexpected response structure.",
                checked_at=checked_at,
            )

        fields = _normalized_fields(data)
        field_aliases = {
            "FileName": ("FileName", "filename", "file-name"),
            "FileSize": ("FileSize", "filesize", "file-size"),
            "MD5": ("MD5",),
            "SHA-1": ("SHA-1", "sha1", "sha_1"),
            "SHA-256": ("SHA-256", "sha256", "sha_256"),
            "SHA-512": ("SHA-512", "sha512", "sha_512"),
            "KnownMalicious": (
                "KnownMalicious",
                "known-malicious",
                "known_malicious",
            ),
            "source": ("source",),
            "db": ("db",),
            "mimetype": ("mimetype", "mime-type", "mime_type"),
            "hashlookup:trust": (
                "hashlookup:trust",
                "hashlookup-trust",
                "hashlookup_trust",
            ),
            "parents": ("parents",),
        }
        metadata = {
            field: _field_value(fields, *aliases)
            for field, aliases in field_aliases.items()
        }
        metadata = {
            field: value
            for field, value in metadata.items()
            if value is not None
        }

        known_malicious = metadata.get("KnownMalicious")
        has_known_malicious_context = _has_non_empty_value(known_malicious)
        details = {
            "normalized_evidence_version": CIRCL_NORMALIZED_EVIDENCE_VERSION,
            "lookup_hash_type": algorithm,
            "lookup_hash": hash_value,
            "metadata": metadata,
        }

        if has_known_malicious_context:
            message = (
                "CIRCL Hashlookup returned known-malicious context for this hash."
            )
            assessment = "malicious"
            classification = "malicious"
            detection_count = 1
            malicious_count = 1
        else:
            message = (
                "Hash found in CIRCL known-file data. The result is known-file "
                "context and not a malware verdict."
            )
            assessment = "inconclusive"
            classification = "unknown"
            detection_count = 0
            malicious_count = 0

        return {
            "provider_key": "circl",
            "provider_name": "CIRCL Hashlookup",
            "provider": "circl",
            "status": "found",
            "message": message,
            "summary": message,
            "assessment": assessment,
            "classification": classification,
            "found": True,
            "stats": None,
            "details": details,
            "flagged_engines": [],
            "detection_count": detection_count,
            "malicious_count": malicious_count,
            "suspicious_count": 0,
            "flagged_engine_count": 0,
            "usable_engine_count": 0,
            "unavailable_engine_count": 0,
            "engines_checked": 0,
            "detection_ratio": None,
            "source": "api",
            "checked_at": checked_at,
        }

    return _empty_result(
        status="not_found",
        message="Hash not found in CIRCL Hashlookup.",
        checked_at=checked_at,
    )


def lookup_circl_hash(
    *,
    sha256: str | None = None,
    sha1: str | None = None,
    md5: str | None = None,
) -> dict[str, Any]:
    """Compatibility alias used by the scan orchestration layer."""

    return lookup_file_hash(
        sha256=sha256,
        sha1=sha1,
        md5=md5,
    )
