import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="cfa-test-")
os.environ["EVIDENCE_DIR"] = str(Path(_tmp) / "evidence")
os.environ["DB_PATH"] = str(Path(_tmp) / "test.db")
os.environ["INGEST_TOKEN"] = "test-token"
os.environ["STORAGE_BACKEND"] = "local"  # tests must never touch S3, whatever .env says
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
