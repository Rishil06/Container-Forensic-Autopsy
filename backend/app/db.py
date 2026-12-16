"""SQLite persistence (schema is portable to PostgreSQL)."""
import json
import sqlite3
from contextlib import contextmanager

from app.config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS images (
  image_id TEXT PRIMARY KEY, name_tag TEXT, repo_tags TEXT, repo_digests TEXT, registry TEXT,
  created_at TEXT, labels TEXT, build_revision TEXT, build_source TEXT,
  provenance_note TEXT, first_seen TEXT
);
CREATE TABLE IF NOT EXISTS cases (
  case_id TEXT PRIMARY KEY, container_id TEXT, opened_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN', chain_head TEXT,
  evidence_count INTEGER NOT NULL DEFAULT 0, last_reconstructed_at TEXT
);
CREATE TABLE IF NOT EXISTS containers (
  container_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, name TEXT, image_id TEXT, image_ref TEXT,
  status TEXT, created_at TEXT, started_at TEXT, stopped_at TEXT, deleted_at TEXT, exit_code INTEGER,
  privileged INTEGER, capabilities TEXT, mounts TEXT, env_redacted TEXT, config TEXT,
  first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
  evidence_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, container_id TEXT NOT NULL, seq INTEGER NOT NULL,
  artifact_type TEXT NOT NULL, event_time TEXT NOT NULL, acquired_at TEXT NOT NULL, source TEXT NOT NULL,
  location TEXT NOT NULL, sha256 TEXT NOT NULL, prev_chain_hash TEXT NOT NULL, chain_hash TEXT NOT NULL,
  integrity_status TEXT NOT NULL DEFAULT 'UNVERIFIED', last_verified_at TEXT,
  attachment_location TEXT, attachment_sha256 TEXT,
  tags TEXT, suspicious INTEGER NOT NULL DEFAULT 0, summary TEXT, payload TEXT NOT NULL,
  UNIQUE(case_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_evidence_container_time ON evidence(container_id, event_time);
CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id, seq);
CREATE TABLE IF NOT EXISTS process_events (
  evidence_id TEXT PRIMARY KEY, pid INTEGER, ppid INTEGER, exe TEXT, cmdline TEXT, uid INTEGER
);
CREATE TABLE IF NOT EXISTS network_events (
  evidence_id TEXT PRIMARY KEY, pid INTEGER, direction TEXT, proto TEXT,
  src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER
);
CREATE TABLE IF NOT EXISTS file_events (
  evidence_id TEXT PRIMARY KEY, pid INTEGER, path TEXT, operation TEXT, file_sha256 TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  finding_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
  title TEXT NOT NULL, description TEXT, technique TEXT, supporting_evidence TEXT,
  first_time TEXT, last_time TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS forensic_gaps (
  gap_id TEXT PRIMARY KEY, case_id TEXT, container_id TEXT, occurred_at TEXT,
  artifact_type TEXT, reason TEXT, recorded_at TEXT
);
CREATE TABLE IF NOT EXISTS integrity_checks (
  check_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, run_at TEXT NOT NULL, result TEXT NOT NULL, details TEXT
);
"""


def connect() -> sqlite3.Connection:
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(settings.db_path), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


@contextmanager
def tx():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with tx() as c:
        c.executescript(SCHEMA)


def jd(value):
    return None if value is None else json.dumps(value, sort_keys=True, default=str)


def jl(value, default=None):
    if value in (None, ""):
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def rows(cursor) -> list:
    return [dict(r) for r in cursor.fetchall()]
