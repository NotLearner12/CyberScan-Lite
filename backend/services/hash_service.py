import hashlib


def calculate_hashes(
    file_bytes: bytes,
) -> dict[str, str]:
    """
    Generate the main cryptographic fingerprints used for
    file identification and threat-intelligence lookups.

    MD5 and SHA-1 are included for file identity and compatibility,
    not for secure password or cryptographic verification.
    SHA-256 remains the primary lookup hash.
    """

    return {
        "md5": hashlib.md5(file_bytes).hexdigest(),
        "sha1": hashlib.sha1(file_bytes).hexdigest(),
        "sha256": hashlib.sha256(file_bytes).hexdigest(),
    }


def calculate_sha256(
    file_bytes: bytes,
) -> str:
    """
    Kept for backward compatibility with older parts of CyberScan.
    """

    return hashlib.sha256(file_bytes).hexdigest()