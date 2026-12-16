"""Integrity reporting when evidence or manifest entries are damaged. No FastAPI needed.
Regression for 2026-11-19: deleting ONE manifest entry made every later record report TAMPERED."""
import os
import stat
import uuid
from pathlib import Path

from app.db import init_db
from app.services import containers as svc
from evidence.evidence_manager import get_manager
from evidence.integrity import verify_case, verify_record


def _case(n=10):
    init_db()
    cid = uuid.uuid4().hex + uuid.uuid4().hex
    r = svc.upsert_container({"container_id": cid, "name": "victim", "status": "running", "created_at": "2026-11-18T10:00:00Z",
                              "privileged": False, "image": {"image_id": "sha256:" + "a" * 64, "name_tag": "x:latest", "repo_digests": []}})
    m = get_manager()
    m.ingest(cid, "LIFECYCLE", "2026-11-18T10:00:00.000000Z", "docker_api", {"action": "create"})
    for i in range(1, n):
        m.ingest(cid, "PROCESS", "2026-11-18T10:00:%02d.000000Z" % i, "falco",
                 {"pid": 100 + i, "ppid": 1, "name": "sh", "exe": "/bin/sh", "cmdline": f"sh -c {i}", "uid": 0})
    return r["case_id"], cid


def _mf(case_id, seq):
    return Path(os.environ["EVIDENCE_DIR"]) / case_id / "_manifest" / f"{seq:010d}.json"


def test_clean_case_passes():
    case_id, _ = _case()
    res = verify_case(case_id)
    assert res["result"] == "PASS" and res["counts"] == {"VERIFIED": 10, "TAMPERED": 0, "MISSING": 0}


def test_first_manifest_entry_deleted_is_one_missing_not_all_tampered():
    case_id, _ = _case()
    os.remove(_mf(case_id, 1))
    res = verify_case(case_id)
    assert res["result"] == "FAIL" and not res["chain_ok"]
    assert res["counts"] == {"VERIFIED": 9, "TAMPERED": 0, "MISSING": 1}, res["counts"]
    miss = [r for r in res["records"] if r["status"] == "MISSING"]
    assert miss[0]["seq"] == 1 and "manifest entry missing" in miss[0]["reasons"]
    assert any("Manifest entry missing: seq 1" in p for p in res["problems"])
    assert not any("Chain link broken" in p for p in res["problems"])      # explained by the gap, reported once


def test_middle_range_deleted():
    case_id, _ = _case()
    for s in (4, 5):
        os.remove(_mf(case_id, s))
    res = verify_case(case_id)
    assert res["counts"] == {"VERIFIED": 8, "TAMPERED": 0, "MISSING": 2}, res["counts"]
    assert any("Manifest entries missing: seq 4-5" in p for p in res["problems"])
    assert res["result"] == "FAIL"


def test_last_manifest_entry_deleted():
    case_id, _ = _case()
    os.remove(_mf(case_id, 10))
    res = verify_case(case_id)
    assert res["result"] == "FAIL" and not res["head_ok"]
    assert res["counts"] == {"VERIFIED": 9, "TAMPERED": 0, "MISSING": 1}, res["counts"]


def test_manifest_entry_altered_still_breaks_chain():          # mirrors test_missing_and_manifest_tamper
    case_id, _ = _case()
    mf = _mf(case_id, 3)
    os.chmod(mf, 0o644)
    mf.write_text(mf.read_text().replace('"sha256":"', '"sha256":"0'))
    res = verify_case(case_id)
    assert res["result"] == "FAIL" and not res["chain_ok"] and res["counts"]["TAMPERED"] >= 1


def test_evidence_object_altered_is_exactly_one_tampered():     # mirrors test_tamper_detected
    case_id, cid = _case()
    t = next(r for r in verify_case(case_id)["records"] if r["artifact_type"] == "PROCESS")
    p = Path(os.environ["EVIDENCE_DIR"]) / case_id / cid / "process" / f"{t['evidence_id']}.json"
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    p.write_text(p.read_text().replace("sh -c", "sh -X"))
    res = verify_case(case_id)
    bad = [r for r in res["records"] if r["status"] == "TAMPERED"]
    assert res["result"] == "FAIL" and len(bad) == 1 and bad[0]["evidence_id"] == t["evidence_id"]
    assert verify_record(t["evidence_id"])["status"] == "TAMPERED"


def test_evidence_object_deleted_is_one_missing():              # mirrors the missing-object half of the existing test
    case_id, cid = _case()
    t = next(r for r in verify_case(case_id)["records"] if r["artifact_type"] == "PROCESS")
    os.remove(Path(os.environ["EVIDENCE_DIR"]) / case_id / cid / "process" / f"{t['evidence_id']}.json")
    res = verify_case(case_id)
    assert res["counts"]["MISSING"] == 1 and res["result"] == "FAIL"


def test_verify_record_reports_missing_manifest_as_missing():
    case_id, _ = _case()
    ev = verify_case(case_id)["records"][0]["evidence_id"]
    os.remove(_mf(case_id, 1))
    assert verify_record(ev)["status"] == "MISSING"
