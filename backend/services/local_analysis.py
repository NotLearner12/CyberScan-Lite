from io import BytesIO
from math import log2
from pathlib import Path
from re import search
from zipfile import BadZipFile, ZipFile


NO_LOCAL_FINDINGS_MESSAGE = "No basic local risk indicators detected."

DOCUMENT_EXTENSIONS = {
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".rtf",
    ".txt",
    ".csv",
}

ARCHIVE_EXTENSIONS = {
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
}

PE_EXTENSIONS = {
    ".exe",
    ".dll",
}

INSTALLER_EXTENSIONS = {
    ".msi",
}

SCRIPT_EXTENSIONS = {
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".sh",
}

JAVA_ARCHIVE_EXTENSIONS = {
    ".jar",
}

DEVELOPER_TEXT_EXTENSIONS = {
    ".py",
    ".ts",
    ".jsx",
    ".tsx",
    ".html",
    ".css",
    ".json",
    ".xml",
    ".yml",
    ".yaml",
}

ANDROID_EXTENSIONS = {
    ".apk",
}

KNOWN_EXTENSIONS = (
    DOCUMENT_EXTENSIONS
    | ARCHIVE_EXTENSIONS
    | PE_EXTENSIONS
    | INSTALLER_EXTENSIONS
    | SCRIPT_EXTENSIONS
    | JAVA_ARCHIVE_EXTENSIONS
    | DEVELOPER_TEXT_EXTENSIONS
    | ANDROID_EXTENSIONS
)

TEXT_LIKE_EXTENSIONS = {
    ".txt",
    ".csv",
    ".rtf",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".sh",
    ".py",
    ".ts",
    ".jsx",
    ".tsx",
    ".html",
    ".css",
    ".json",
    ".xml",
    ".yml",
    ".yaml",
}

ZIP_BASED_EXTENSIONS = {
    ".zip",
    ".docx",
    ".xlsx",
    ".pptx",
    ".apk",
    ".jar",
}

OLE_BASED_EXTENSIONS = {
    ".doc",
    ".xls",
    ".ppt",
    ".msi",
}

EXECUTABLE_OR_SCRIPT_EXTENSIONS = (
    PE_EXTENSIONS
    | INSTALLER_EXTENSIONS
    | SCRIPT_EXTENSIONS
    | JAVA_ARCHIVE_EXTENSIONS
)

EXTENSION_CONTEXT_DESCRIPTIONS = {
    ".exe": "Windows executable",
    ".dll": "Windows executable/library",
    ".msi": "Windows installer",
    ".bat": "Windows batch script",
    ".cmd": "Windows command script",
    ".ps1": "PowerShell script",
    ".vbs": "VBScript",
    ".js": "JavaScript",
    ".sh": "shell script",
    ".jar": "Java runnable archive",
}

COMMON_DECOY_EXTENSIONS = {
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".txt",
    ".csv",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".zip",
    ".rar",
    ".7z",
}

FILENAME_LURE_TERMS = {
    "account",
    "document",
    "invoice",
    "payment",
    "receipt",
    "resume",
    "scan",
    "security",
    "update",
    "urgent",
}

BIDIRECTIONAL_FILENAME_CHARACTERS = {
    "\u202a",
    "\u202b",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}

EXPECTED_MIME_TYPES = {
    ".pdf": {
        "application/pdf",
        "application/octet-stream",
    },
    ".doc": {
        "application/msword",
        "application/octet-stream",
    },
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
        "application/octet-stream",
    },
    ".xls": {
        "application/vnd.ms-excel",
        "application/octet-stream",
    },
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
        "application/octet-stream",
    },
    ".ppt": {
        "application/vnd.ms-powerpoint",
        "application/octet-stream",
    },
    ".pptx": {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/zip",
        "application/octet-stream",
    },
    ".rtf": {
        "application/rtf",
        "text/rtf",
        "text/plain",
        "application/octet-stream",
    },
    ".txt": {
        "text/plain",
        "application/octet-stream",
    },
    ".csv": {
        "text/csv",
        "text/plain",
        "application/vnd.ms-excel",
        "application/octet-stream",
    },
    ".zip": {
        "application/zip",
        "application/x-zip-compressed",
        "application/octet-stream",
    },
    ".rar": {
        "application/vnd.rar",
        "application/x-rar-compressed",
        "application/octet-stream",
    },
    ".7z": {
        "application/x-7z-compressed",
        "application/octet-stream",
    },
    ".tar": {
        "application/x-tar",
        "application/octet-stream",
    },
    ".gz": {
        "application/gzip",
        "application/x-gzip",
        "application/octet-stream",
    },
    ".exe": {
        "application/x-msdownload",
        "application/vnd.microsoft.portable-executable",
        "application/octet-stream",
    },
    ".dll": {
        "application/x-msdownload",
        "application/vnd.microsoft.portable-executable",
        "application/octet-stream",
    },
    ".msi": {
        "application/x-msi",
        "application/octet-stream",
    },
    ".apk": {
        "application/vnd.android.package-archive",
        "application/zip",
        "application/octet-stream",
    },
    ".jar": {
        "application/java-archive",
        "application/zip",
        "application/octet-stream",
    },
}

PDF_STRONG_TOKENS = {
    b"/javascript": (
        35,
        "PDF contains JavaScript-related actions.",
    ),
    b"/js": (
        25,
        "PDF contains abbreviated JavaScript action markers.",
    ),
    b"/openaction": (
        30,
        "PDF contains an OpenAction entry that may run content when opened.",
    ),
    b"/launch": (
        45,
        "PDF contains a Launch action marker.",
    ),
    b"/embeddedfile": (
        35,
        "PDF contains embedded file markers.",
    ),
    b"/aa": (
        20,
        "PDF contains additional-action markers.",
    ),
    b"/richmedia": (
        30,
        "PDF contains RichMedia markers.",
    ),
}

PDF_WEAK_TOKENS = {
    b"/acroform": (
        5,
        "PDF contains AcroForm form structures.",
    ),
}

PE_RUNTIME_CAPABILITY_PATTERNS = {
    b"virtualalloc",
    b"virtualprotect",
    b"loadlibrary",
    b"getprocaddress",
}

PE_INJECTION_PATTERNS = {
    b"createremotethread",
    b"writeprocessmemory",
    b"ntwritevirtualmemory",
    b"setwindowshookex",
    b"queueuserapc",
}

PE_NETWORK_PATTERNS = {
    b"wininet.dll",
    b"urlmon.dll",
    b"winhttp.dll",
    b"ws2_32.dll",
    b"internetopen",
    b"internetreadfile",
    b"urldownloadtofile",
    b"http://",
    b"https://",
}

PE_SHELL_EXECUTION_PATTERNS = {
    b"powershell",
    b"cmd.exe",
    b"wscript.exe",
    b"cscript.exe",
    b"mshta.exe",
    b"rundll32.exe",
}

PE_PERSISTENCE_PATTERNS = {
    b"schtasks",
    b"reg add",
    b"\\startup",
    b"currentversion\\run",
    b"currentversion\\runonce",
    b"appdata",
    b"programdata",
}

PE_CREDENTIAL_PATTERNS = {
    b"password",
    b"passwd",
    b"cookie",
    b"token",
    b"credential",
    b"wallet",
    b"keystore",
}

PACKER_BYTE_PATTERNS = {
    b"upx0",
    b"upx1",
    b"upx!",
    b"themida",
    b"vmprotect",
    b"enigma",
}

SCRIPT_STRONG_PATTERNS = {
    "encodedcommand": (
        45,
        "Script contains PowerShell EncodedCommand usage.",
    ),
    "frombase64string": (
        35,
        "Script contains Base64 decoding behavior.",
    ),
    "invoke-expression": (
        40,
        "Script contains Invoke-Expression usage.",
    ),
    "iex ": (
        30,
        "Script contains short-form PowerShell IEX execution.",
    ),
    "downloadstring": (
        35,
        "Script contains remote DownloadString behavior.",
    ),
    "system.net.webclient": (
        25,
        "Script references System.Net.WebClient for network download behavior.",
    ),
    "mshta": (
        30,
        "Script references mshta execution.",
    ),
    "certutil": (
        25,
        "Script references certutil, often abused for decoding or downloading payloads.",
    ),
}

SCRIPT_WEAK_PATTERNS = {
    "start-process": (
        10,
        "Script starts another process.",
    ),
    "wscript.shell": (
        15,
        "Script references Windows Script Host shell automation.",
    ),
    "curl ": (
        10,
        "Script references curl for network retrieval.",
    ),
    "wget ": (
        10,
        "Script references wget for network retrieval.",
    ),
    "eval(": (
        10,
        "Script contains eval-style dynamic execution.",
    ),
    "atob(": (
        10,
        "Script contains browser Base64 decoding behavior.",
    ),
    "exec(": (
        10,
        "Script contains exec-style dynamic execution.",
    ),
    "subprocess": (
        5,
        "Script references subprocess execution.",
    ),
    "os.system": (
        10,
        "Script references os.system command execution.",
    ),
    "socket": (
        5,
        "Script references socket networking behavior.",
    ),
    "chmod +x": (
        10,
        "Script changes executable permissions.",
    ),
}

ARCHIVE_RISKY_EXTENSIONS = (
    EXECUTABLE_OR_SCRIPT_EXTENSIONS
    | PE_EXTENSIONS
    | INSTALLER_EXTENSIONS
    | JAVA_ARCHIVE_EXTENSIONS
)

NESTED_ARCHIVE_EXTENSIONS = (
    ARCHIVE_EXTENSIONS
    | JAVA_ARCHIVE_EXTENSIONS
    | ANDROID_EXTENSIONS
)

JAVA_EXPECTED_NATIVE_LIBRARY_EXTENSIONS = {
    ".dll",
    ".so",
    ".dylib",
    ".jnilib",
}

JAVA_EXPECTED_NATIVE_PATH_MARKERS = {
    "/native/",
    "/jni/",
    "/jna/",
    "/jansi/",
}

JAVA_EXPECTED_SUPPORT_EXECUTABLE_PREFIXES = {
    "lib/distutils/command/",
}

RELEASE_ARCHIVE_HINTS = {
    "win",
    "windows",
    "x86",
    "x64",
    "amd64",
    "linux",
    "darwin",
    "mac",
    "macos",
    "arm64",
    "portable",
    "release",
}


def looks_like_text(
    file_bytes: bytes,
) -> bool:
    if not file_bytes:
        return False

    sample = file_bytes[:4096]

    if b"\x00" in sample:
        return False

    try:
        sample.decode("utf-8")
        return True

    except UnicodeDecodeError:
        pass

    try:
        sample.decode("utf-16")
        return True

    except UnicodeDecodeError:
        return False


def decode_text_sample(
    file_bytes: bytes,
) -> str:
    sample = file_bytes[:200_000]

    for encoding in (
        "utf-8",
        "utf-16",
        "latin-1",
    ):
        try:
            return sample.decode(
                encoding,
                errors="ignore",
            )

        except UnicodeError:
            continue

    return ""


def calculate_entropy(
    data: bytes,
) -> float:
    if not data:
        return 0.0

    counts = [0] * 256

    for byte in data:
        counts[byte] += 1

    entropy = 0.0
    length = len(data)

    for count in counts:
        if count == 0:
            continue

        probability = count / length
        entropy -= probability * log2(probability)

    return entropy


def detect_zip_based_type(
    file_bytes: bytes,
    claimed_extension: str,
) -> str:
    try:
        with ZipFile(BytesIO(file_bytes)) as archive:
            file_names = archive.namelist()

    except BadZipFile:
        return "unknown"

    file_name_set = set(file_names)

    if (
        "[Content_Types].xml" in file_name_set
        and any(name.startswith("word/") for name in file_names)
    ):
        return ".docx"

    if (
        "[Content_Types].xml" in file_name_set
        and any(name.startswith("xl/") for name in file_names)
    ):
        return ".xlsx"

    if (
        "[Content_Types].xml" in file_name_set
        and any(name.startswith("ppt/") for name in file_names)
    ):
        return ".pptx"

    if (
        "AndroidManifest.xml" in file_name_set
        or any(name.endswith(".dex") for name in file_names)
    ):
        return ".apk"

    if (
        "META-INF/MANIFEST.MF" in file_name_set
        or any(name.endswith(".class") for name in file_names)
    ):
        return ".jar"

    if claimed_extension in ZIP_BASED_EXTENSIONS:
        return claimed_extension

    return ".zip"


def detect_file_type(
    file_bytes: bytes,
    claimed_extension: str = "",
) -> str:
    claimed_extension = claimed_extension.lower()

    if file_bytes.startswith(b"%PDF-"):
        return ".pdf"

    if file_bytes.startswith(b"MZ"):
        if claimed_extension in PE_EXTENSIONS:
            return claimed_extension

        return ".exe"

    if file_bytes.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
        if claimed_extension in OLE_BASED_EXTENSIONS:
            return claimed_extension

        return ".ole"

    if file_bytes.startswith(b"PK"):
        return detect_zip_based_type(
            file_bytes=file_bytes,
            claimed_extension=claimed_extension,
        )

    if file_bytes.startswith(b"Rar!\x1A\x07"):
        return ".rar"

    if file_bytes.startswith(b"7z\xBC\xAF\x27\x1C"):
        return ".7z"

    if file_bytes.startswith(b"\x1F\x8B"):
        return ".gz"

    if len(file_bytes) > 262 and file_bytes[257:262] == b"ustar":
        return ".tar"

    if file_bytes.startswith(b"{\\rtf"):
        return ".rtf"

    if claimed_extension in TEXT_LIKE_EXTENSIONS and looks_like_text(file_bytes):
        return claimed_extension

    return "unknown"


def get_file_category(
    extension: str,
) -> str:
    if extension in DOCUMENT_EXTENSIONS:
        return "document"

    if extension in ARCHIVE_EXTENSIONS:
        return "archive"

    if extension in PE_EXTENSIONS:
        return "portable_executable"

    if extension in INSTALLER_EXTENSIONS:
        return "installer"

    if extension in SCRIPT_EXTENSIONS:
        return "script"

    if extension in JAVA_ARCHIVE_EXTENSIONS:
        return "java_archive"

    if extension in DEVELOPER_TEXT_EXTENSIONS:
        return "developer_text"

    if extension in ANDROID_EXTENSIONS:
        return "android_package"

    return "unknown"


def is_signature_compatible(
    extension: str,
    detected_type: str,
) -> bool:
    if not extension:
        return False

    if detected_type == "unknown":
        return True

    if extension == detected_type:
        return True

    if extension in PE_EXTENSIONS and detected_type in PE_EXTENSIONS:
        return True

    if extension in OLE_BASED_EXTENSIONS and detected_type == ".ole":
        return True

    if extension in ZIP_BASED_EXTENSIONS and detected_type == ".zip":
        return True

    return False


def has_suspicious_double_extension(
    suffixes: list[str],
) -> bool:
    if len(suffixes) < 2:
        return False

    previous_extension = suffixes[-2]
    final_extension = suffixes[-1]

    if previous_extension == ".tar" and final_extension == ".gz":
        return False

    if final_extension in EXECUTABLE_OR_SCRIPT_EXTENSIONS:
        return previous_extension in COMMON_DECOY_EXTENSIONS

    return False


def analyze_filename_indicators(
    filename: str,
    extension: str,
    strong_indicators: list[str],
    weak_indicators: list[str],
) -> tuple[int, int]:
    """Assess filename deception signals without treating names as malware proof."""

    strong_score = 0
    weak_score = 0
    normalized_filename = filename.lower()

    if any(
        character in filename
        for character in BIDIRECTIONAL_FILENAME_CHARACTERS
    ):
        strong_score += 35
        strong_indicators.append(
            "Filename contains a Unicode bidirectional control character that can obscure extension ordering."
        )

    if filename.rstrip(" .") != filename:
        weak_score += 10
        weak_indicators.append(
            "Filename ends with a space or dot, which can be displayed differently on Windows."
        )

    if extension in EXECUTABLE_OR_SCRIPT_EXTENSIONS:
        matched_terms = sorted(
            term
            for term in FILENAME_LURE_TERMS
            if term in normalized_filename
        )

        if matched_terms:
            weak_score += 10
            weak_indicators.append(
                "Executable or script filename uses document or urgency-style lure wording: "
                f"{', '.join(matched_terms[:3])}."
            )

    return strong_score, weak_score


def get_risk_bucket(
    risk_score: int,
) -> str:
    if risk_score >= 70:
        return "High"

    if risk_score >= 30:
        return "Medium"

    return "Low"


def get_pe_header_offset(
    file_bytes: bytes,
) -> int | None:
    if len(file_bytes) < 64 or not file_bytes.startswith(b"MZ"):
        return None

    pe_offset = int.from_bytes(
        file_bytes[60:64],
        byteorder="little",
        signed=False,
    )

    if pe_offset <= 0 or pe_offset + 4 > len(file_bytes):
        return None

    if file_bytes[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return None

    return pe_offset


def get_matching_pattern_count(
    lowered_bytes: bytes,
    patterns: set[bytes],
) -> int:
    count = 0

    for pattern in patterns:
        if pattern in lowered_bytes:
            count += 1

    return count


def calculate_quality_gated_risk_score(
    strong_score: int,
    weak_score: int,
    strong_indicators: list[str],
) -> int:
    """
    Weak signals must not be allowed to create High risk by accumulation.

    If there are no strong indicators, weak evidence is capped at 25.
    This keeps normal installers, release ZIPs, and runtime bundles in Low.
    """

    capped_weak_score = min(
        weak_score,
        25,
    )

    if not strong_indicators:
        return capped_weak_score

    return min(
        strong_score + capped_weak_score,
        100,
    )


def build_risk_score_breakdown(
    strong_score: int,
    weak_score: int,
    strong_indicators: list[str],
    final_score: int,
) -> dict[str, int | bool | str]:
    """Return the scoring inputs so local risk remains explainable."""

    applied_weak_score = min(weak_score, 25)

    return {
        "strong_indicator_score": strong_score,
        "weak_indicator_score": weak_score,
        "weak_score_cap": 25,
        "applied_weak_score": applied_weak_score,
        "weak_score_capped": weak_score > applied_weak_score,
        "has_strong_indicators": bool(strong_indicators),
        "final_score": final_score,
        "method": (
            "Strong indicators retain their score; weak indicators are capped at "
            "25 and cannot independently produce a High local-risk result."
        ),
    }


def build_finding_details(
    strong_indicators: list[str],
    weak_indicators: list[str],
    capability_notes: list[str],
    negative_checks: list[str],
) -> list[dict[str, str]]:
    """Expose local findings with a severity and a human-readable explanation."""

    details: list[dict[str, str]] = []

    for explanation in strong_indicators:
        details.append(
            {
                "severity": "high",
                "category": "risk_indicator",
                "explanation": explanation,
            }
        )

    for explanation in weak_indicators:
        details.append(
            {
                "severity": "medium",
                "category": "risk_indicator",
                "explanation": explanation,
            }
        )

    for explanation in capability_notes:
        details.append(
            {
                "severity": "info",
                "category": "context",
                "explanation": explanation,
            }
        )

    for explanation in negative_checks:
        details.append(
            {
                "severity": "info",
                "category": "negative_check",
                "explanation": explanation,
            }
        )

    return details


def get_entropy_summary(
    file_bytes: bytes,
) -> dict[str, int | float | bool | None]:
    """Estimate byte entropy from a bounded sample for contextual analysis."""

    sample = file_bytes[:256_000]

    if len(sample) < 4096:
        return {
            "sample_size": len(sample),
            "bits_per_byte": None,
            "high_entropy": False,
        }

    entropy = calculate_entropy(
        sample,
    )

    return {
        "sample_size": len(sample),
        "bits_per_byte": round(entropy, 2),
        "high_entropy": entropy >= 7.4,
    }


def is_mime_unavailable(
    mime_type: str,
) -> bool:
    normalized_mime = (mime_type or "").strip().lower()

    return normalized_mime in {
        "",
        "unavailable",
        "unknown",
        "none",
        "null",
    }


def analyze_pe_static_indicators(
    file_bytes: bytes,
    strong_indicators: list[str],
    weak_indicators: list[str],
    capability_notes: list[str],
    negative_checks: list[str],
) -> tuple[int, int]:
    """
    PE analysis is intentionally conservative.

    Normal PE files, installers, and runtimes often contain dynamic-loading,
    networking, AppData, credential-word, and high-entropy strings.

    These become capability notes, not automatic danger.
    Strong PE risk requires higher-quality behavior chains.
    """

    if not file_bytes.startswith(b"MZ"):
        return 0, 0

    strong_score = 0
    weak_score = 0

    pe_header_offset = get_pe_header_offset(
        file_bytes=file_bytes,
    )

    if pe_header_offset is None:
        weak_indicators.append(
            "PE-style file starts with MZ but a valid PE header was not confirmed."
        )

    else:
        capability_notes.append(
            "PE header was detected."
        )

    lowered_bytes = file_bytes[:1_000_000].lower()

    runtime_capability_count = get_matching_pattern_count(
        lowered_bytes=lowered_bytes,
        patterns=PE_RUNTIME_CAPABILITY_PATTERNS,
    )

    injection_count = get_matching_pattern_count(
        lowered_bytes=lowered_bytes,
        patterns=PE_INJECTION_PATTERNS,
    )

    network_count = get_matching_pattern_count(
        lowered_bytes=lowered_bytes,
        patterns=PE_NETWORK_PATTERNS,
    )

    shell_execution_count = get_matching_pattern_count(
        lowered_bytes=lowered_bytes,
        patterns=PE_SHELL_EXECUTION_PATTERNS,
    )

    persistence_count = get_matching_pattern_count(
        lowered_bytes=lowered_bytes,
        patterns=PE_PERSISTENCE_PATTERNS,
    )

    credential_count = get_matching_pattern_count(
        lowered_bytes=lowered_bytes,
        patterns=PE_CREDENTIAL_PATTERNS,
    )

    packer_count = get_matching_pattern_count(
        lowered_bytes=lowered_bytes,
        patterns=PACKER_BYTE_PATTERNS,
    )

    has_runtime_capabilities = runtime_capability_count > 0
    has_injection = injection_count > 0
    has_networking = network_count > 0
    has_shell_execution = shell_execution_count > 0
    has_persistence = persistence_count > 0
    has_credentials = credential_count > 0
    has_packer_markers = packer_count > 0

    entropy_sample = file_bytes[:1_000_000]
    high_entropy = False

    if len(entropy_sample) >= 4096:
        entropy = calculate_entropy(
            entropy_sample,
        )

        high_entropy = entropy >= 7.4

    if has_runtime_capabilities:
        capability_notes.append(
            "PE file contains normal runtime or dynamic-loading capability strings."
        )

    if has_networking:
        capability_notes.append(
            "PE file contains networking-related strings."
        )

    if has_persistence:
        capability_notes.append(
            "PE file contains user-profile, AppData, startup, or persistence-related strings."
        )

    if has_credentials:
        capability_notes.append(
            "PE file contains credential, password, token, cookie, or wallet-related words."
        )

    if high_entropy:
        capability_notes.append(
            "PE file has high byte entropy; this can be normal for compressed installers but may also indicate packing."
        )

    if (
        has_injection
        and has_runtime_capabilities
    ):
        strong_score += 45
        strong_indicators.append(
            "PE file contains a process-injection style combination of memory-management and injection-related APIs."
        )

    elif has_injection:
        weak_score += 20
        weak_indicators.append(
            "PE file contains process-injection related API strings."
        )

    if (
        has_shell_execution
        and has_networking
    ):
        strong_score += 40
        strong_indicators.append(
            "PE file combines shell-execution strings with networking-related strings."
        )

    elif has_shell_execution:
        weak_score += 15
        weak_indicators.append(
            "PE file contains shell or script-execution strings."
        )

    if (
        has_persistence
        and has_shell_execution
    ):
        strong_score += 35
        strong_indicators.append(
            "PE file combines persistence-related strings with shell-execution behavior."
        )

    if (
        has_packer_markers
        and (
            has_injection
            or has_shell_execution
        )
    ):
        strong_score += 40
        strong_indicators.append(
            "PE file combines packer/protector markers with injection or shell-execution behavior."
        )

    elif (
        has_packer_markers
        and high_entropy
    ):
        weak_score += 20
        weak_indicators.append(
            "PE file combines packer/protector markers with high entropy."
        )

    elif has_packer_markers:
        weak_score += 15
        weak_indicators.append(
            "PE file contains packer or protector markers."
        )

    if not strong_indicators:
        negative_checks.append(
            "No strong PE behavior-chain indicator was detected."
        )

    return strong_score, weak_score


def analyze_pdf_static_indicators(
    file_bytes: bytes,
    strong_indicators: list[str],
    weak_indicators: list[str],
    negative_checks: list[str],
) -> tuple[int, int]:
    lowered_bytes = file_bytes[:1_000_000].lower()

    strong_score = 0
    weak_score = 0
    found_strong_pdf_indicator = False

    for token, payload in PDF_STRONG_TOKENS.items():
        score, message = payload

        if token in lowered_bytes:
            strong_score += score
            strong_indicators.append(
                message,
            )
            found_strong_pdf_indicator = True

    for token, payload in PDF_WEAK_TOKENS.items():
        score, message = payload

        if token in lowered_bytes:
            weak_score += score
            weak_indicators.append(
                message,
            )

    if not found_strong_pdf_indicator:
        negative_checks.append(
            "No strong PDF launch, JavaScript, embedded-file, or active-content marker was detected."
        )

    return strong_score, weak_score


def analyze_office_zip_indicators(
    file_bytes: bytes,
    extension: str,
    strong_indicators: list[str],
    weak_indicators: list[str],
    negative_checks: list[str],
) -> tuple[int, int]:
    if extension not in {
        ".docx",
        ".xlsx",
        ".pptx",
    }:
        return 0, 0

    try:
        with ZipFile(BytesIO(file_bytes)) as archive:
            infos = archive.infolist()
            file_names = [
                info.filename
                for info in infos
            ]

    except BadZipFile:
        weak_indicators.append(
            "Office-style ZIP document could not be opened for structure inspection."
        )
        return 0, 10

    strong_score = 0
    weak_score = 0
    found_strong_office_indicator = False

    lowered_names = [
        name.lower()
        for name in file_names
    ]

    if any(name.endswith("vbaproject.bin") for name in lowered_names):
        strong_score += 55
        strong_indicators.append(
            "Office document contains vbaProject.bin, indicating embedded macros."
        )
        found_strong_office_indicator = True

    if any("activex" in name for name in lowered_names):
        strong_score += 35
        strong_indicators.append(
            "Office document contains ActiveX-related content."
        )
        found_strong_office_indicator = True

    if any("oleobject" in name or "embeddings/" in name for name in lowered_names):
        strong_score += 30
        strong_indicators.append(
            "Office document contains embedded object content."
        )
        found_strong_office_indicator = True

    if any("externallinks/" in name for name in lowered_names):
        weak_score += 15
        weak_indicators.append(
            "Office document contains external-link structures."
        )

    external_relationship_found = False

    try:
        with ZipFile(BytesIO(file_bytes)) as archive:
            for info in infos[:300]:
                name = info.filename.lower()

                if not name.endswith(".rels"):
                    continue

                if info.file_size > 200_000:
                    continue

                try:
                    content = archive.read(info)[:200_000].lower()

                except RuntimeError:
                    continue

                if (
                    b'targetmode="external"' in content
                    or b"targetmode='external'" in content
                ):
                    external_relationship_found = True
                    break

    except BadZipFile:
        return strong_score, weak_score

    if external_relationship_found:
        weak_score += 15
        weak_indicators.append(
            "Office document contains external relationship targets."
        )

    if not found_strong_office_indicator:
        negative_checks.append(
            "No macro, ActiveX, or embedded-object structure was detected in the Office document."
        )

    return strong_score, weak_score


def is_expected_java_runtime_entry(
    normalized_name: str,
    entry_extension: str,
) -> bool:
    lowered_name = normalized_name.lower()

    if entry_extension in JAVA_EXPECTED_NATIVE_LIBRARY_EXTENSIONS:
        if lowered_name.startswith("meta-inf/native/"):
            return True

        if lowered_name.startswith("jni/"):
            return True

        if any(marker in lowered_name for marker in JAVA_EXPECTED_NATIVE_PATH_MARKERS):
            return True

    if entry_extension == ".exe":
        if any(
            lowered_name.startswith(prefix)
            for prefix in JAVA_EXPECTED_SUPPORT_EXECUTABLE_PREFIXES
        ):
            return True

    return False


def is_likely_release_archive_name(
    filename: str,
) -> bool:
    archive_stem = Path(filename).stem.lower()

    has_number = any(
        character.isdigit()
        for character in archive_stem
    )

    has_release_hint = any(
        hint in archive_stem
        for hint in RELEASE_ARCHIVE_HINTS
    )

    return has_number and has_release_hint


def is_root_level_entry(
    normalized_name: str,
) -> bool:
    return "/" not in normalized_name.strip("/")


def is_single_release_executable_entry(
    filename: str,
    risky_entries: list[str],
) -> bool:
    if len(risky_entries) != 1:
        return False

    entry_name = risky_entries[0]
    entry_path = Path(entry_name)

    if not is_root_level_entry(entry_name):
        return False

    if entry_path.suffix.lower() not in PE_EXTENSIONS:
        return False

    if not is_likely_release_archive_name(filename):
        return False

    archive_stem = Path(filename).stem.lower()
    entry_stem = entry_path.stem.lower()

    return entry_stem in archive_stem or archive_stem.startswith(entry_stem)


def analyze_zip_archive_indicators(
    filename: str,
    file_bytes: bytes,
    extension: str,
    strong_indicators: list[str],
    weak_indicators: list[str],
    capability_notes: list[str],
    negative_checks: list[str],
) -> tuple[int, int]:
    if extension not in ZIP_BASED_EXTENSIONS:
        return 0, 0

    try:
        with ZipFile(BytesIO(file_bytes)) as archive:
            infos = archive.infolist()

    except BadZipFile:
        weak_indicators.append(
            "ZIP-based file could not be opened for archive structure inspection."
        )
        return 0, 10

    strong_score = 0
    weak_score = 0

    if len(infos) > 1000:
        if extension == ".jar":
            weak_score += 5
            weak_indicators.append(
                "Java archive contains a large number of entries, which is common for standalone runtime bundles."
            )

        else:
            weak_score += 10
            weak_indicators.append(
                "Archive contains a large number of entries."
            )

    risky_entries: list[str] = []
    expected_java_runtime_entries: list[str] = []
    double_extension_entries: list[str] = []
    encrypted_entries = 0
    nested_archive_entries = 0
    suspicious_compression_entries = 0

    for info in infos:
        normalized_name = info.filename.replace(
            "\\",
            "/",
        )

        suffixes = [
            suffix.lower()
            for suffix in Path(normalized_name).suffixes
        ]

        entry_extension = suffixes[-1] if suffixes else ""

        if entry_extension in ARCHIVE_RISKY_EXTENSIONS:
            if (
                extension == ".jar"
                and is_expected_java_runtime_entry(
                    normalized_name=normalized_name,
                    entry_extension=entry_extension,
                )
            ):
                expected_java_runtime_entries.append(
                    normalized_name,
                )

            else:
                risky_entries.append(
                    normalized_name,
                )

        if has_suspicious_double_extension(suffixes):
            double_extension_entries.append(
                normalized_name,
            )

        if entry_extension in NESTED_ARCHIVE_EXTENSIONS:
            nested_archive_entries += 1

        if info.flag_bits & 0x1:
            encrypted_entries += 1

        if (
            info.compress_size > 0
            and info.file_size >= 1_000_000
            and info.file_size / info.compress_size >= 100
        ):
            suspicious_compression_entries += 1

    if expected_java_runtime_entries:
        weak_score += 10
        weak_indicators.append(
            "Java archive contains native/runtime support entries in expected locations: "
            f"{', '.join(expected_java_runtime_entries[:5])}."
        )

    if double_extension_entries:
        strong_score += 40
        strong_indicators.append(
            "Archive contains possible deceptive double-extension entries: "
            f"{', '.join(double_extension_entries[:5])}."
        )

    if risky_entries:
        if is_single_release_executable_entry(
            filename=filename,
            risky_entries=risky_entries,
        ):
            weak_score += 10
            weak_indicators.append(
                "Archive appears to contain a single release executable matching the archive name: "
                f"{risky_entries[0]}."
            )

        elif len(risky_entries) == 1:
            weak_score += 20
            weak_indicators.append(
                "Archive contains one executable, installer, script, or runnable entry: "
                f"{risky_entries[0]}."
            )

        else:
            strong_score += 35
            strong_indicators.append(
                "Archive contains multiple executable, installer, script, or runnable entries in unexpected locations: "
                f"{', '.join(risky_entries[:5])}."
            )

    if encrypted_entries:
        if risky_entries:
            strong_score += 35
            strong_indicators.append(
                f"Archive contains {encrypted_entries} encrypted entry/entries along with runnable content."
            )

        else:
            weak_score += 20
            weak_indicators.append(
                f"Archive contains {encrypted_entries} encrypted entry/entries."
            )

    if nested_archive_entries:
        if extension == ".jar":
            weak_score += 5
            weak_indicators.append(
                f"Java archive contains {nested_archive_entries} nested archive-style entry/entries."
            )

        else:
            weak_score += 10
            weak_indicators.append(
                f"Archive contains {nested_archive_entries} nested archive-style entry/entries."
            )

    if suspicious_compression_entries:
        strong_score += 35
        strong_indicators.append(
            "Archive contains entries with unusually high compression ratios."
        )

    if (
        not risky_entries
        and not double_extension_entries
        and not encrypted_entries
        and not suspicious_compression_entries
    ):
        negative_checks.append(
            "No deceptive archive payload, encrypted runnable content, or suspicious compression pattern was detected."
        )

    return strong_score, weak_score


def analyze_script_static_indicators(
    file_bytes: bytes,
    extension: str,
    strong_indicators: list[str],
    weak_indicators: list[str],
    capability_notes: list[str],
    negative_checks: list[str],
) -> tuple[int, int]:
    if (
        extension not in SCRIPT_EXTENSIONS
        and extension not in DEVELOPER_TEXT_EXTENSIONS
    ):
        return 0, 0

    text = decode_text_sample(
        file_bytes=file_bytes,
    )

    lowered_text = text.lower()
    strong_score = 0
    weak_score = 0
    found_strong_script_indicator = False

    for pattern, payload in SCRIPT_STRONG_PATTERNS.items():
        score, message = payload

        if pattern in lowered_text:
            if extension in DEVELOPER_TEXT_EXTENSIONS:
                weak_score += min(
                    score,
                    20,
                )
                weak_indicators.append(
                    message,
                )

            else:
                strong_score += score
                strong_indicators.append(
                    message,
                )
                found_strong_script_indicator = True

    for pattern, payload in SCRIPT_WEAK_PATTERNS.items():
        score, message = payload

        if pattern in lowered_text:
            if extension in DEVELOPER_TEXT_EXTENSIONS:
                capability_notes.append(
                    message,
                )

            else:
                weak_score += score
                weak_indicators.append(
                    message,
                )

    lines = text.splitlines()

    if any(len(line) > 1000 for line in lines):
        weak_score += 15
        weak_indicators.append(
            "Script contains unusually long lines, which can indicate obfuscation."
        )

    if search(
        r"[A-Za-z0-9+/]{180,}={0,2}",
        text,
    ):
        if extension in SCRIPT_EXTENSIONS:
            strong_score += 35
            strong_indicators.append(
                "Script contains a long Base64-like string."
            )
            found_strong_script_indicator = True

        else:
            weak_score += 15
            weak_indicators.append(
                "Developer text file contains a long Base64-like string."
            )

    if text:
        sample = text[:20_000]

        non_alnum_count = sum(
            1
            for character in sample
            if not character.isalnum()
            and not character.isspace()
        )

        symbol_ratio = non_alnum_count / max(
            len(sample),
            1,
        )

        if symbol_ratio > 0.35 and len(sample) > 500:
            weak_score += 10
            weak_indicators.append(
                "Script has a high symbol density, which can indicate obfuscation."
            )

    if not found_strong_script_indicator:
        negative_checks.append(
            "No strong script execution, encoded-command, or payload-obfuscation indicator was detected."
        )

    return strong_score, weak_score


def analyze_file(
    filename: str,
    mime_type: str,
    file_size: int,
    file_bytes: bytes,
) -> dict:
    suffixes = [
        suffix.lower()
        for suffix in Path(filename).suffixes
    ]

    extension = suffixes[-1] if suffixes else ""
    file_category = get_file_category(extension)

    detected_type = detect_file_type(
        file_bytes=file_bytes,
        claimed_extension=extension,
    )

    strong_indicators: list[str] = []
    weak_indicators: list[str] = []
    capability_notes: list[str] = []
    negative_checks: list[str] = []

    strong_score = 0
    weak_score = 0

    filename_strong_score, filename_weak_score = analyze_filename_indicators(
        filename=filename,
        extension=extension,
        strong_indicators=strong_indicators,
        weak_indicators=weak_indicators,
    )
    strong_score += filename_strong_score
    weak_score += filename_weak_score

    if not extension:
        weak_score += 20
        weak_indicators.append(
            "The filename has no extension, which limits basic file-type validation."
        )

    elif extension not in KNOWN_EXTENSIONS:
        weak_score += 20
        weak_indicators.append(
            f"The file extension {extension} is not part of the current Quick Scan allowlist."
        )

    if has_suspicious_double_extension(suffixes):
        previous_extension = suffixes[-2]

        strong_score += 40
        strong_indicators.append(
            "Possible deceptive double extension detected: "
            f"{previous_extension}{extension}."
        )

    else:
        negative_checks.append(
            "No suspicious double extension was detected."
        )

    if (
        extension
        and detected_type != "unknown"
        and not is_signature_compatible(
            extension=extension,
            detected_type=detected_type,
        )
    ):
        strong_score += 40
        strong_indicators.append(
            "Extension/signature mismatch: filename claims "
            f"{extension}, but file contents indicate {detected_type}."
        )

    else:
        negative_checks.append(
            "No extension/signature mismatch was detected."
        )

    if detected_type == "unknown":
        if extension in TEXT_LIKE_EXTENSIONS:
            capability_notes.append(
                "No binary file signature was expected for this text-based file type."
            )

        elif extension in KNOWN_EXTENSIONS:
            weak_score += 15
            weak_indicators.append(
                "No recognized file signature was detected for this file type."
            )

        else:
            weak_score += 20
            weak_indicators.append(
                "No recognized file signature was detected."
            )

    expected_mime_types = EXPECTED_MIME_TYPES.get(extension)
    normalized_mime_type = (mime_type or "").strip().lower()

    mime_mismatch = (
        expected_mime_types is not None
        and not is_mime_unavailable(normalized_mime_type)
        and normalized_mime_type not in expected_mime_types
    )

    if mime_mismatch:
        weak_score += 10
        weak_indicators.append(
            "The reported MIME type does not match the file extension."
        )

    elif is_mime_unavailable(normalized_mime_type):
        capability_notes.append(
            "Browser MIME type was unavailable or not reported."
        )

    if extension in EXECUTABLE_OR_SCRIPT_EXTENSIONS:
        weak_score += 10
        extension_description = EXTENSION_CONTEXT_DESCRIPTIONS.get(
            extension,
            "executable, installer, script, or runnable archive",
        )
        weak_indicators.append(
            f"The filename uses {extension} {extension_description} extension."
        )

    if file_size < 1024:
        if extension in TEXT_LIKE_EXTENSIONS:
            capability_notes.append(
                "The file is small, which is common for text, script, and developer files."
            )

        elif extension in KNOWN_EXTENSIONS:
            weak_score += 10
            weak_indicators.append(
                "The file is unusually small for this file category."
            )

    if detected_type in PE_EXTENSIONS or extension in PE_EXTENSIONS:
        pe_strong_score, pe_weak_score = analyze_pe_static_indicators(
            file_bytes=file_bytes,
            strong_indicators=strong_indicators,
            weak_indicators=weak_indicators,
            capability_notes=capability_notes,
            negative_checks=negative_checks,
        )

        strong_score += pe_strong_score
        weak_score += pe_weak_score

    if detected_type == ".pdf" or extension == ".pdf":
        pdf_strong_score, pdf_weak_score = analyze_pdf_static_indicators(
            file_bytes=file_bytes,
            strong_indicators=strong_indicators,
            weak_indicators=weak_indicators,
            negative_checks=negative_checks,
        )

        strong_score += pdf_strong_score
        weak_score += pdf_weak_score

    if extension in {
        ".docx",
        ".xlsx",
        ".pptx",
    }:
        office_strong_score, office_weak_score = analyze_office_zip_indicators(
            file_bytes=file_bytes,
            extension=extension,
            strong_indicators=strong_indicators,
            weak_indicators=weak_indicators,
            negative_checks=negative_checks,
        )

        strong_score += office_strong_score
        weak_score += office_weak_score

    if extension in ZIP_BASED_EXTENSIONS:
        archive_strong_score, archive_weak_score = analyze_zip_archive_indicators(
            filename=filename,
            file_bytes=file_bytes,
            extension=extension,
            strong_indicators=strong_indicators,
            weak_indicators=weak_indicators,
            capability_notes=capability_notes,
            negative_checks=negative_checks,
        )

        strong_score += archive_strong_score
        weak_score += archive_weak_score

    if (
        extension in SCRIPT_EXTENSIONS
        or extension in DEVELOPER_TEXT_EXTENSIONS
    ):
        script_strong_score, script_weak_score = analyze_script_static_indicators(
            file_bytes=file_bytes,
            extension=extension,
            strong_indicators=strong_indicators,
            weak_indicators=weak_indicators,
            capability_notes=capability_notes,
            negative_checks=negative_checks,
        )

        strong_score += script_strong_score
        weak_score += script_weak_score

    entropy_summary = get_entropy_summary(
        file_bytes=file_bytes,
    )
    is_windows_pe = (
        file_bytes.startswith(b"MZ")
        and get_pe_header_offset(file_bytes) is not None
    )

    if (
        entropy_summary["high_entropy"]
        and detected_type not in PE_EXTENSIONS
        and extension not in ZIP_BASED_EXTENSIONS
    ):
        capability_notes.append(
            "The sampled file content has high byte entropy. This can be normal "
            "for compressed or encrypted content and is not malware proof."
        )

    risk_score = calculate_quality_gated_risk_score(
        strong_score=strong_score,
        weak_score=weak_score,
        strong_indicators=strong_indicators,
    )

    risk_score = max(
        0,
        min(
            risk_score,
            100,
        ),
    )

    risk_bucket = get_risk_bucket(
        risk_score=risk_score,
    )

    findings = (
        strong_indicators
        + weak_indicators
        + capability_notes
    )

    if not findings:
        findings.append(
            NO_LOCAL_FINDINGS_MESSAGE
        )

    finding_details = build_finding_details(
        strong_indicators=strong_indicators,
        weak_indicators=weak_indicators,
        capability_notes=capability_notes,
        negative_checks=negative_checks,
    )

    return {
        "extension": extension or "unknown",
        "detected_type": detected_type,
        "file_category": file_category,
        "mime_mismatch": mime_mismatch,
        "risk_score": risk_score,
        "risk_bucket": risk_bucket,
        "findings": findings,
        "finding_details": finding_details,
        "risk_score_breakdown": build_risk_score_breakdown(
            strong_score=strong_score,
            weak_score=weak_score,
            strong_indicators=strong_indicators,
            final_score=risk_score,
        ),
        "entropy": entropy_summary,
        "windows_executable": is_windows_pe,
        "strong_indicators": strong_indicators,
        "weak_indicators": weak_indicators,
        "capability_notes": capability_notes,
        "negative_checks": negative_checks,
    }
