import os
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv


load_dotenv()


@dataclass(frozen=True)
class Settings:
    """
    Central backend configuration for CyberScan Lite.

    This file keeps environment, upload, database, report,
    cache, provider, and CORS settings in one place.
    """

    project_root: Path = Path(__file__).resolve().parents[2]

    # ---------------------------------------------------------
    # Upload limits
    # ---------------------------------------------------------
    max_file_size_mb: int = int(
        os.getenv("MAX_FILE_SIZE_MB", "100")
    )

    max_files: int = int(
        os.getenv("MAX_FILES", "5")
    )

    max_total_upload_size_mb: int = int(
        os.getenv("MAX_TOTAL_UPLOAD_SIZE_MB", "100")
    )

    # ---------------------------------------------------------
    # History and report retention
    # ---------------------------------------------------------
    history_retention_days: int = int(
        os.getenv("HISTORY_RETENTION_DAYS", "7")
    )

    report_retention_days: int = int(
        os.getenv("REPORT_RETENTION_DAYS", "60")
    )

    # ---------------------------------------------------------
    # Database
    # ---------------------------------------------------------
    database_folder_name: str = os.getenv(
        "DATABASE_FOLDER_NAME",
        "database",
    )

    database_file_name: str = os.getenv(
        "DATABASE_FILE_NAME",
        "cyberscan.db",
    )
    database_url: str | None = os.getenv("DATABASE_URL")

    # Durable report storage is opt-in so local development remains simple.
    report_storage_backend: str = os.getenv(
        "REPORT_STORAGE_BACKEND", "local"
    ).strip().lower()
    reports_s3_bucket: str | None = os.getenv("REPORTS_S3_BUCKET")
    reports_s3_region: str = os.getenv("REPORTS_S3_REGION", "auto")
    reports_s3_endpoint_url: str | None = os.getenv("REPORTS_S3_ENDPOINT_URL")
    reports_s3_access_key_id: str | None = os.getenv("REPORTS_S3_ACCESS_KEY_ID")
    reports_s3_secret_access_key: str | None = os.getenv(
        "REPORTS_S3_SECRET_ACCESS_KEY"
    )
    reports_s3_prefix: str = os.getenv("REPORTS_S3_PREFIX", "cyberscan-reports")

    # ---------------------------------------------------------
    # Reports
    # ---------------------------------------------------------
    reports_folder_name: str = os.getenv(
        "REPORTS_FOLDER_NAME",
        "reports",
    )

    # ---------------------------------------------------------
    # Threat-intelligence cache
    # ---------------------------------------------------------
    threat_intel_cache_days: int = int(
        os.getenv("THREAT_INTEL_CACHE_DAYS", "7")
    )

    # ---------------------------------------------------------
    # Provider timeouts
    # ---------------------------------------------------------
    provider_timeout_seconds: int = int(
        os.getenv("PROVIDER_TIMEOUT_SECONDS", "20")
    )

    # ---------------------------------------------------------
    # VirusTotal
    # ---------------------------------------------------------
    virustotal_api_key: str | None = (
        os.getenv("VIRUSTOTAL_API_KEY")
        or os.getenv("VT_API_KEY")
    )

    virustotal_file_url: str = os.getenv(
        "VIRUSTOTAL_FILE_URL",
        "https://www.virustotal.com/api/v3/files",
    )

    # ---------------------------------------------------------
    # MalwareBazaar
    # ---------------------------------------------------------
    malwarebazaar_api_key: str | None = os.getenv(
        "MALWAREBAZAAR_API_KEY"
    )

    malwarebazaar_api_url: str = os.getenv(
        "MALWAREBAZAAR_API_URL",
        "https://mb-api.abuse.ch/api/v1/",
    )

    # ---------------------------------------------------------
    # CORS
    # ---------------------------------------------------------
    cors_origins_raw: str = os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    )

    # OAuth and browser sessions. Credentials are supplied by the runtime,
    # never by the frontend bundle.
    auth_session_secret: str | None = os.getenv("AUTH_SESSION_SECRET")
    frontend_origin: str = os.getenv(
        "FRONTEND_ORIGIN", "http://localhost:5173"
    )
    backend_public_url: str = os.getenv(
        "BACKEND_PUBLIC_URL", "http://localhost:8000"
    )
    auth_cookie_secure: bool = os.getenv(
        "AUTH_COOKIE_SECURE", "false"
    ).lower() == "true"
    auth_cookie_samesite: str = os.getenv(
        "AUTH_COOKIE_SAMESITE", "lax"
    ).lower()
    auth_session_days: int = int(os.getenv("AUTH_SESSION_DAYS", "7"))

    github_client_id: str | None = os.getenv("GITHUB_CLIENT_ID")
    github_client_secret: str | None = os.getenv("GITHUB_CLIENT_SECRET")
    google_client_id: str | None = os.getenv("GOOGLE_CLIENT_ID")
    google_client_secret: str | None = os.getenv("GOOGLE_CLIENT_SECRET")
    linkedin_client_id: str | None = os.getenv("LINKEDIN_CLIENT_ID")
    linkedin_client_secret: str | None = os.getenv("LINKEDIN_CLIENT_SECRET")

    @property
    def max_file_size_bytes(self) -> int:
        return self.max_file_size_mb * 1024 * 1024

    @property
    def max_total_upload_size_bytes(self) -> int:
        return self.max_total_upload_size_mb * 1024 * 1024

    @property
    def database_directory(self) -> Path:
        return self.project_root / self.database_folder_name

    @property
    def database_path(self) -> Path:
        return self.database_directory / self.database_file_name

    @property
    def uses_postgres(self) -> bool:
        return bool(
            self.database_url
            and self.database_url.lower().startswith(
                ("postgres://", "postgresql://")
            )
        )

    @property
    def reports_directory(self) -> Path:
        return self.project_root / self.reports_folder_name

    @property
    def threat_intel_cache_lifetime(self) -> timedelta:
        return timedelta(days=self.threat_intel_cache_days)

    @property
    def cors_origins(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins_raw.split(",")
            if origin.strip()
        ]


settings = Settings()
