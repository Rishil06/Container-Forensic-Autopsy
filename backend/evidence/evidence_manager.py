"""Evidence ingest: redact -> classify -> write to external storage -> hash -> chain -> manifest -> DB.

Every record is a canonical JSON object stored at   <case>/<container>/<type>/<evidence_id>.json
Every record has a manifest entry stored at          <case>/_manifest/<seq>.json   (independent of the database)
"""
import logging
import threading
import uuid

from app.db import jd, tx
from app.services import containers as svc
from app.timeutil import iso, now_iso, parse_ts
from evidence.hashing import GENESIS, canonical_json, chain_hash, sha256_bytes
from evidence.redaction import redact_obj
from evidence.storage import get_storage
from reconstruction.rules import classify, is_suspicious, summarize

log = logging.getLogger("evidence")
ALLOWED_TYPES = {"LIFECYCLE", "PROCESS", "NETWORK", "FILE", "FILE_CONTENT", "CONFIG", "GAP", "INFRA"}


class UnknownContainer(Exception):
    pass


def evidence_key(case_id, container_id, artifact_type, evidence_id) -> str:
    return f"{case_id}/{container_id}/{artifact_type.lower()}/{evidence_id}.json"


def attachment_key(case_id, container_id, evidence_id) -> str:
    return f"{case_id}/{container_id}/file_content/{evidence_id}.bin"


def manifest_key(case_id, seq) -> str:
    return f"{case_id}/_manifest/{seq:010d}.json"


class EvidenceManager:
    def __init__(self, storage=None):
        self.storage = storage or get_storage()
        self._locks, self._glock = {}, threading.Lock()

    def _lock(self, case_id):
        with self._glock:
            return self._locks.setdefault(case_id, threading.Lock())

    def ingest(self, container_id, artifact_type, event_time, source, payload, attachment: bytes | None = None) -> dict:
        if artifact_type not in ALLOWED_TYPES:
            raise ValueError(f"unknown artifact_type {artifact_type}")
        cid = svc.resolve_container_id(container_id)
        if not cid:
            raise UnknownContainer(container_id)
        with tx() as c:
            case_id = c.execute("SELECT case_id FROM containers WHERE container_id=?", (cid,)).fetchone()["case_id"]
        event_iso = iso(parse_ts(event_time))
        payload = redact_obj(payload or {})
        tags = classify(artifact_type, payload)
        summary = summarize(artifact_type, payload)
        evidence_id = str(uuid.uuid4())
        acquired = now_iso()

        with self._lock(case_id), tx() as c:
            case = c.execute("SELECT chain_head, evidence_count FROM cases WHERE case_id=?", (case_id,)).fetchone()
            seq = case["evidence_count"] + 1
            prev = case["chain_head"] or GENESIS
            record = {"evidence_id": evidence_id, "case_id": case_id, "container_id": cid, "artifact_type": artifact_type,
                      "event_time": event_iso, "acquired_at": acquired, "source": source, "seq": seq, "payload": payload}
            att_loc = att_sha = None
            if attachment is not None:
                att_sha = sha256_bytes(attachment)
                att_loc = self.storage.put(attachment_key(case_id, cid, evidence_id), attachment)
                record["attachment"] = {"location": att_loc, "sha256": att_sha, "size": len(attachment)}
            data = canonical_json(record)
            sha = sha256_bytes(data)
            location = self.storage.put(evidence_key(case_id, cid, artifact_type, evidence_id), data)
            chain = chain_hash(prev, sha, evidence_id, event_iso, seq)
            entry = {"seq": seq, "evidence_id": evidence_id, "artifact_type": artifact_type, "event_time": event_iso,
                     "acquired_at": acquired, "sha256": sha, "location": location, "prev_chain_hash": prev,
                     "chain_hash": chain, "attachment_sha256": att_sha}
            c.execute(
                """INSERT INTO evidence(evidence_id,case_id,container_id,seq,artifact_type,event_time,acquired_at,source,
                   location,sha256,prev_chain_hash,chain_hash,integrity_status,attachment_location,attachment_sha256,
                   tags,suspicious,summary,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'UNVERIFIED',?,?,?,?,?,?)""",
                (evidence_id, case_id, cid, seq, artifact_type, event_iso, acquired, source, location, sha, prev, chain,
                 att_loc, att_sha, jd(tags), int(is_suspicious(tags)), summary, jd(payload)))
            self._derived(c, evidence_id, artifact_type, payload)
            self.storage.put(manifest_key(case_id, seq), canonical_json(entry))
            c.execute("UPDATE cases SET chain_head=?, evidence_count=? WHERE case_id=?", (chain, seq, case_id))
            if artifact_type == "LIFECYCLE" and payload.get("action") in ("die", "stop"):
                c.execute("UPDATE containers SET stopped_at=? WHERE container_id=? AND (stopped_at IS NULL OR stopped_at='')",
                          (event_iso, cid))

        if artifact_type == "LIFECYCLE" and payload.get("action") == "destroy":
            self._auto_reconstruct(case_id)
        return {"evidence_id": evidence_id, "case_id": case_id, "container_id": cid, "seq": seq, "sha256": sha,
                "chain_hash": chain, "location": location, "tags": tags}

    @staticmethod
    def _derived(c, eid, typ, p):
        if typ == "PROCESS":
            c.execute("INSERT INTO process_events VALUES(?,?,?,?,?,?)",
                      (eid, p.get("pid"), p.get("ppid"), p.get("exe"), p.get("cmdline"), p.get("uid")))
        elif typ == "NETWORK":
            c.execute("INSERT INTO network_events VALUES(?,?,?,?,?,?,?,?)",
                      (eid, p.get("pid"), p.get("direction"), p.get("proto"), p.get("src_ip"), p.get("src_port"),
                       p.get("dst_ip"), p.get("dst_port")))
        elif typ in ("FILE", "FILE_CONTENT"):
            c.execute("INSERT INTO file_events VALUES(?,?,?,?,?)",
                      (eid, p.get("pid"), p.get("path"), p.get("operation") or "content", p.get("file_sha256")))

    def record_gap(self, container_id, artifact_type, reason, occurred_at=None) -> dict:
        """Failed / missing collection is itself evidence. Never silently skipped."""
        occurred = iso(parse_ts(occurred_at)) if occurred_at else now_iso()
        cid = svc.resolve_container_id(container_id) if container_id else None
        case_id = None
        if cid:
            with tx() as c:
                case_id = c.execute("SELECT case_id FROM containers WHERE container_id=?", (cid,)).fetchone()["case_id"]
        with tx() as c:
            c.execute("INSERT INTO forensic_gaps VALUES(?,?,?,?,?,?,?)",
                      (str(uuid.uuid4()), case_id, cid, occurred, artifact_type, reason, now_iso()))
        log.warning("FORENSIC GAP container=%s type=%s: %s", container_id, artifact_type, reason)
        if cid:
            return self.ingest(cid, "GAP", occurred, "collector", {"missing_artifact_type": artifact_type, "reason": reason})
        return {"case_id": None}

    @staticmethod
    def _auto_reconstruct(case_id):
        try:
            from reconstruction.engine import reconstruct
            reconstruct(case_id, persist=True)
        except Exception:  # never let reconstruction break ingestion
            log.exception("auto-reconstruction failed for %s", case_id)


_manager = None


def get_manager() -> EvidenceManager:
    global _manager
    if _manager is None:
        _manager = EvidenceManager()
    return _manager


# --- concurrency fix (_SHARED_FIX) ---
_GLOCK = threading.Lock()
_CASE_LOCKS = {}
_MGR_LOCK = threading.Lock()


def _shared_case_lock(self, case_id):
    with _GLOCK:
        return _CASE_LOCKS.setdefault(case_id, threading.Lock())


EvidenceManager._lock = _shared_case_lock


def get_manager() -> EvidenceManager:
    global _manager
    if _manager is None:
        with _MGR_LOCK:
            if _manager is None:
                _manager = EvidenceManager()
    return _manager
