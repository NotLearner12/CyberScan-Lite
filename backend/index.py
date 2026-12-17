"""Vercel entry point for the CyberScan Lite FastAPI application.

This deployment is intended for API smoke testing. Production use still
requires durable database/report storage and configured authentication.
"""

from main import app

__all__ = ["app"]
