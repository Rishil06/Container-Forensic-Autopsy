"""Central configuration. Everything is read from environment variables / .env"""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")


def _path(name: str, default: str) -> Path:
    p = Path(os.environ.get(name, default))
    return p if p.is_absolute() else (ROOT / p)


class Settings:
    def __init__(self) -> None:
        self.root = ROOT
        self.evidence_dir = _path("EVIDENCE_DIR", "evidence")
        self.runtime_dir = _path("RUNTIME_DIR", "runtime")
        self.db_path = _path("DB_PATH", "runtime/forensics.db")
        self.ingest_token = os.environ.get("INGEST_TOKEN", "change-me-dev-token")

        # storage: local | s3
        self.storage_backend = os.environ.get("STORAGE_BACKEND", "local").lower()
        self.s3_bucket = os.environ.get("S3_BUCKET", "")
        self.s3_prefix = os.environ.get("S3_PREFIX", "forensic-evidence")
        self.s3_region = os.environ.get("AWS_REGION", "us-east-1")
        self.s3_object_lock_mode = os.environ.get("S3_OBJECT_LOCK_MODE", "")  # GOVERNANCE | COMPLIANCE | ""
        self.s3_retention_days = int(os.environ.get("S3_RETENTION_DAYS", "30"))

        # agent
        self.api_url = os.environ.get("API_URL", "http://127.0.0.1:8000")
        self.falco_log = _path("FALCO_LOG", "runtime/falco/events.json")
        self.monitor_mode = os.environ.get("MONITOR_MODE", "all")  # all | labeled
        self.snapshot_interval = int(os.environ.get("SNAPSHOT_INTERVAL", "10"))
        self.max_file_capture_bytes = int(os.environ.get("MAX_FILE_CAPTURE_BYTES", str(1024 * 1024)))

        self.cors_origins = [o.strip() for o in os.environ.get(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]


settings = Settings()
