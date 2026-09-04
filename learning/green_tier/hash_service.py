"""Pure Python hashing functions. These are intentionally easy to rebuild."""

import hashlib


def calculate_hashes(file_bytes: bytes) -> dict[str, str]:
    """Return MD5, SHA-1, and SHA-256 fingerprints for a byte sequence."""

    return {
        "md5": hashlib.md5(file_bytes).hexdigest(),
        "sha1": hashlib.sha1(file_bytes).hexdigest(),
        "sha256": hashlib.sha256(file_bytes).hexdigest(),
    }


def calculate_sha256(file_bytes: bytes) -> str:
    """Return only the primary SHA-256 fingerprint."""

    return hashlib.sha256(file_bytes).hexdigest()

