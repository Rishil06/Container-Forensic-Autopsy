"""Reconstruction engine. Reads ONLY the database metadata and the external evidence store.
It never talks to Docker, so it works after the container has been deleted."""
import json

from app.db import jl, jd, rows, tx
from app.timeutil import now_iso, parse_ts
from evidence.evidence_manager import evidence_key
from evidence.hashing import sha256_bytes
from evidence.storage import get_storage
from reconstruction.correlation import analyze
from reconstruction.lineage import build_lineage
from reconstruction.timeline import build_timeline


def load_events(case_id, storage=None):
    storage = storage or get_storage()
    with tx() as c:
        recs = rows(c.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY seq", (case_id,)))
    events = []
    for r in recs:
        integrity, payload = "VERIFIED", None
        try:
            data = storage.get(evidence_key(case_id, r["container_id"], r["artifact_type"], r["evidence_id"]))
            if sha256_bytes(data) != r["sha256"]:
                integrity = "TAMPERED"
            payload = json.loads(data)["payload"]
        except FileNotFoundError:
            integrity, payload = "MISSING", jl(r["payload"], {})   # fall back to DB copy, clearly flagged
        events.append({"evidence_id": r["evidence_id"], "seq": r["seq"], "type": r["artifact_type"],
                       "time": parse_ts(r["event_time"]), "time_iso": r["event_time"], "acquired_at": r["acquired_at"],
                       "source": r["source"], "payload": payload, "integrity": integrity, "sha256": r["sha256"],
                       "tags": jl(r["tags"], []), "suspicious": bool(r["suspicious"]), "summary": r["summary"]})
    return events


def reconstruct(case_id: str, persist: bool = False, storage=None) -> dict:
    with tx() as c:
        case = c.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not case:
            raise KeyError(case_id)
        case = dict(case)
        cont = dict(c.execute("SELECT * FROM containers WHERE container_id=?", (case["container_id"],)).fetchone())
        img = c.execute("SELECT * FROM images WHERE image_id=?", (cont["image_id"],)).fetchone() if cont.get("image_id") else None
        gaps = rows(c.execute("SELECT * FROM forensic_gaps WHERE case_id=? ORDER BY occurred_at", (case_id,)))
    image = None
    if img:
        image = dict(img)
        for k in ("repo_tags", "repo_digests", "labels"):
            image[k] = jl(image[k], [] if k != "labels" else {})
    for k in ("capabilities", "mounts", "env_redacted", "config"):
        cont[k] = jl(cont[k])
    events = load_events(case_id, storage)
    result = analyze(case_id, events, cont, gaps)
    idx = result.pop("index")
    timeline = build_timeline(events)
    lineage = build_lineage(cont, image, events, result["findings"], idx)
    counts = {}
    for e in events:
        counts[e["type"]] = counts.get(e["type"], 0) + 1
    out = {
        "case": case, "container": cont, "image": image, "generated_at": now_iso(),
        "container_deleted": bool(cont.get("deleted_at")),
        "data_source": "preserved evidence store (no Docker access used)",
        "stats": {"evidence_total": len(events), "by_type": counts, "suspicious_events": sum(1 for e in events if e["suspicious"]),
                  "integrity_failures": sum(1 for e in events if e["integrity"] != "VERIFIED")},
        "timeline": timeline, "findings": result["findings"], "missing_evidence": result["missing"],
        "process_tree": result["process_tree"], "lineage": lineage,
        "note": "OBSERVED = present in preserved evidence. INFERRED = analytical conclusion drawn from observations; verify before relying on it.",
    }
    if persist:
        with tx() as c:
            c.execute("DELETE FROM findings WHERE case_id=?", (case_id,))
            for f in result["findings"]:
                c.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                          (f["finding_id"], case_id, f["kind"], f["severity"], f["title"], f["description"], f["technique"],
                           jd(f["supporting_evidence"]), f["first_time"], f["last_time"], out["generated_at"]))
            c.execute("UPDATE cases SET last_reconstructed_at=? WHERE case_id=?", (out["generated_at"], case_id))
    return out
