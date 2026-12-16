"""Integrity verification: re-hash stored objects and check them against BOTH the manifest (in the evidence store)
and the database, then validate the hash chain and the chain head.

Statuses:  VERIFIED | TAMPERED | MISSING
Limit: a hash chain proves internal consistency. An attacker who can rewrite storage AND database AND the whole chain
can still forge a consistent history, which is why AWS mode adds Object Lock + versioning + restricted IAM.
"""
import json
import uuid

from app.db import jd, jl, rows, tx
from app.timeutil import now_iso
from evidence.evidence_manager import attachment_key, evidence_key
from evidence.hashing import GENESIS, chain_hash, sha256_bytes
from evidence.storage import get_storage


def load_manifest(storage, case_id):
    entries = []
    for k in storage.list(f"{case_id}/_manifest/"):
        try:
            entries.append(json.loads(storage.get(k)))
        except Exception:
            entries.append({"_unreadable": k})
    return entries


def verify_case(case_id: str, storage=None) -> dict:
    storage = storage or get_storage()
    with tx() as c:
        case = c.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not case:
            raise KeyError(case_id)
        recs = rows(c.execute("SELECT * FROM evidence WHERE case_id=? ORDER BY seq", (case_id,)))
    problems, bad_seq = [], set()
    manifest = load_manifest(storage, case_id)
    good = sorted([m for m in manifest if "_unreadable" not in m], key=lambda m: m["seq"])
    for m in manifest:
        if "_unreadable" in m:
            problems.append(f"Unreadable manifest object {m['_unreadable']}")

    chain_ok, prev, prev_seq = True, GENESIS, 0
    for m in good:
        gap = m["seq"] > prev_seq + 1
        if gap:                      # report a deleted/missing range ONCE, then keep validating the entries after it
            chain_ok = False
            lo, hi = prev_seq + 1, m["seq"] - 1
            problems.append(f"Manifest entry missing: seq {lo}" if lo == hi else f"Manifest entries missing: seq {lo}-{hi}")
        elif m["seq"] != prev_seq + 1:
            chain_ok = False
            bad_seq.add(m["seq"])
            problems.append(f"Manifest sequence out of order at seq {m['seq']}")
        if m["prev_chain_hash"] != prev:
            chain_ok = False
            if gap:                  # expected consequence of the missing entry, not tampering with this record
                problems.append(f"Chain cannot be validated across the missing entries before seq {m['seq']}")
            else:
                bad_seq.add(m["seq"])
                problems.append(f"Chain link broken at seq {m['seq']}")
        if chain_hash(m["prev_chain_hash"], m["sha256"], m["evidence_id"], m["event_time"], m["seq"]) != m["chain_hash"]:
            chain_ok = False
            bad_seq.add(m["seq"])
            problems.append(f"Manifest entry {m['seq']} does not match its chain hash")
        prev, prev_seq = m["chain_hash"], m["seq"]
    head_ok = (case["chain_head"] or GENESIS) == prev and len(good) == case["evidence_count"]
    if not head_ok:
        problems.append(f"Chain head / record count mismatch (db count {case['evidence_count']}, manifest {len(good)})")

    by_seq = {m["seq"]: m for m in good}
    db_seqs = {r["seq"] for r in recs}
    for s in by_seq:
        if s not in db_seqs:
            problems.append(f"Manifest entry {s} has no database record (record deleted from DB?)")

    results, counts = [], {"VERIFIED": 0, "TAMPERED": 0, "MISSING": 0}
    for r in recs:
        status, reasons = "VERIFIED", []
        m = by_seq.get(r["seq"])
        if m is None:
            status = "MISSING"
            reasons.append("manifest entry missing")
        else:
            if (m["evidence_id"], m["sha256"], m["chain_hash"]) != (r["evidence_id"], r["sha256"], r["chain_hash"]):
                status = "TAMPERED"
                reasons.append("database record differs from manifest")
            if r["seq"] in bad_seq:
                status = "TAMPERED"
                reasons.append("hash chain broken at this entry")
        try:
            data = storage.get(evidence_key(case_id, r["container_id"], r["artifact_type"], r["evidence_id"]))
            if sha256_bytes(data) != r["sha256"]:
                status = "TAMPERED"
                reasons.append("stored object hash does not match recorded SHA-256")
        except FileNotFoundError:
            status = "MISSING"
            reasons.append("stored object not found")
        if r["attachment_sha256"]:
            try:
                a = storage.get(attachment_key(case_id, r["container_id"], r["evidence_id"]))
                if sha256_bytes(a) != r["attachment_sha256"]:
                    status = "TAMPERED"
                    reasons.append("attachment hash mismatch")
            except FileNotFoundError:
                status = "MISSING"
                reasons.append("attachment not found")
        counts[status] += 1
        results.append({"evidence_id": r["evidence_id"], "seq": r["seq"], "artifact_type": r["artifact_type"],
                        "sha256": r["sha256"], "status": status, "reasons": reasons})

    overall = "PASS" if (not problems and counts["TAMPERED"] == 0 and counts["MISSING"] == 0 and chain_ok and head_ok) else "FAIL"
    run_at = now_iso()
    summary = {"case_id": case_id, "run_at": run_at, "result": overall, "chain_ok": chain_ok, "head_ok": head_ok,
               "manifest_entries": len(good), "db_records": len(recs), "counts": counts, "problems": problems,
               "records": results}
    with tx() as c:
        for x in results:
            c.execute("UPDATE evidence SET integrity_status=?, last_verified_at=? WHERE evidence_id=?",
                      (x["status"], run_at, x["evidence_id"]))
        c.execute("INSERT INTO integrity_checks VALUES(?,?,?,?,?)",
                  (str(uuid.uuid4()), case_id, run_at, overall, jd({k: v for k, v in summary.items() if k != "records"})))
    return summary


def verify_record(evidence_id: str, storage=None) -> dict:
    storage = storage or get_storage()
    with tx() as c:
        r = c.execute("SELECT * FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
    if not r:
        raise KeyError(evidence_id)
    r = dict(r)
    status, reasons = "VERIFIED", []
    try:
        actual = sha256_bytes(storage.get(evidence_key(r["case_id"], r["container_id"], r["artifact_type"], evidence_id)))
        if actual != r["sha256"]:
            status = "TAMPERED"
            reasons.append("stored object hash does not match recorded SHA-256")
    except FileNotFoundError:
        actual, status = None, "MISSING"
        reasons.append("stored object not found")
    try:
        m = json.loads(storage.get(f"{r['case_id']}/_manifest/{r['seq']:010d}.json"))
        if m["sha256"] != r["sha256"]:
            status = "TAMPERED"
            reasons.append("manifest hash differs from database hash")
    except FileNotFoundError:
        status = "MISSING" if status == "VERIFIED" else status
        reasons.append("manifest entry missing")
    except Exception:
        status = "TAMPERED" if status == "VERIFIED" else status
        reasons.append("manifest entry unreadable")
    with tx() as c:
        c.execute("UPDATE evidence SET integrity_status=?, last_verified_at=? WHERE evidence_id=?", (status, now_iso(), evidence_id))
    return {"evidence_id": evidence_id, "recorded_sha256": r["sha256"], "actual_sha256": actual, "status": status, "reasons": reasons}
