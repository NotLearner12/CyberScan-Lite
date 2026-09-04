"""Small configuration module for the green-tier exercise."""

import os


APP_NAME = os.getenv("CYBERSCAN_APP_NAME", "CyberScan Green Tier")
APP_VERSION = os.getenv("CYBERSCAN_APP_VERSION", "0.1.0")
ENVIRONMENT = os.getenv("CYBERSCAN_ENVIRONMENT", "development")
MAX_FILE_SIZE_MB = int(os.getenv("CYBERSCAN_MAX_FILE_SIZE_MB", "100"))

