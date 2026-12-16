"""Read APIs used by the dashboard (bind the server to localhost or put it behind auth in real deployments)."""
import json

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from app.db import jl, rows, tx
from app.services import containers as svc
from evidence.integrity import verify_case, verify_record
from reconstruction.engine import reconstruct

router = APIRouter(prefix="/api", tags=["dashboard"])


def _case_or_404(case_id):
    with tx() as c:
        r = c.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
    if not r:
        raise HTTPException(404, f"case {case_id} not found")
    return dict(r)


@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/overview")
def overview():
    with tx() as c:
        one = lambda q: c.execute(q).fetchone()[0]
        total = one("SELECT COUNT(*) FROM containers")
        active = one("SELECT COUNT(*) FROM containers WHERE status='running' AND deleted_at IS NULL")
        deleted = one("SELECT COUNT(*) FROM containers WHERE deleted_at IS NOT NULL")
        by_type = {r["artifact_type"]: r["n"] for r in c.execute("SELECT artifact_type, COUNT(*) n FROM evidence GROUP BY artifact_type")}
        integ = {r["integrity_status"]: r["n"] for r in c.execute("SELECT integrity_status, COUNT(*) n FROM evidence GROUP BY integrity_status")}
        return {
            "containers_total": total, "containers_active": active, "containers_terminated": total - active, "containers_deleted": deleted,
            "cases_total": one("SELECT COUNT(*) FROM cases"), "evidence_total": one("SELECT COUNT(*) FROM evidence"),
            "suspicious_events": one("SELECT COUNT(*) FROM evidence WHERE suspicious=1"),
            "forensic_gaps": one("SELECT COUNT(*) FROM forensic_gaps"),
            "evidence_by_type": by_type, "integrity": integ,
            "recent_suspicious": rows(c.execute(
                "SELECT evidence_id, case_id, event_time, artifact_type, summary FROM evidence WHERE suspicious=1 ORDER BY event_time DESC LIMIT 8")),
        }


@router.get("/lookup")
def lookup(q: str):
    r = svc.lookup(q)
    if not r:
        raise HTTPException(404, "no case or container matches that id, name or case number")
    return r


@router.get("/containers")
def containers(status: str | None = None):
    sql = """SELECT c.container_id, c.case_id, c.name, c.image_ref, c.status, c.created_at, c.started_at, c.stopped_at, c.deleted_at,
             cs.status AS case_status, cs.last_reconstructed_at, cs.evidence_count,
             (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.case_id AND e.artifact_type='PROCESS') AS process_events,
             (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.case_id AND e.artifact_type='NETWORK') AS network_events,
             (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.case_id AND e.artifact_type IN ('FILE','FILE_CONTENT')) AS file_events,
             (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.case_id AND e.suspicious=1) AS suspicious_events
             FROM containers c JOIN cases cs ON cs.case_id=c.case_id"""
    args = []
    if status == "active":
        sql += " WHERE c.status='running' AND c.deleted_at IS NULL"
    elif status == "terminated":
        sql += " WHERE NOT (c.status='running' AND c.deleted_at IS NULL)"
    sql += " ORDER BY c.first_seen DESC"
    with tx() as c:
        return rows(c.execute(sql, args))


@router.get("/containers/{container_id}")
def container(container_id: str):
    cid = svc.resolve_container_id(container_id)
    if not cid:
        raise HTTPException(404, "unknown container")
    with tx() as c:
        r = dict(c.execute("SELECT * FROM containers WHERE container_id=?", (cid,)).fetchone())
        img = c.execute("SELECT * FROM images WHERE image_id=?", (r["image_id"],)).fetchone()
    for k in ("capabilities", "mounts", "env_redacted", "config"):
        r[k] = jl(r[k])
    r["image"] = dict(img) if img else None
    return r


@router.get("/cases")
def cases():
    with tx() as c:
        return rows(c.execute("SELECT * FROM cases ORDER BY opened_at DESC"))


@router.get("/cases/{case_id}")
def case(case_id: str):
    return _case_or_404(case_id)


@router.get("/evidence")
def evidence(case_id: str | None = None, container_id: str | None = None, type: str | None = None,
             suspicious: bool | None = None, limit: int = Query(200, le=2000), offset: int = 0):
    where, args = [], []
    if case_id:
        where.append("case_id=?"); args.append(case_id)
    if container_id:
        where.append("container_id LIKE ?"); args.append(container_id + "%")
    if type:
        where.append("artifact_type=?"); args.append(type.upper())
    if suspicious is not None:
        where.append("suspicious=?"); args.append(int(suspicious))
    w = (" WHERE " + " AND ".join(where)) if where else ""
    with tx() as c:
        total = c.execute(f"SELECT COUNT(*) FROM evidence{w}", args).fetchone()[0]
        items = rows(c.execute(
            f"""SELECT evidence_id, case_id, container_id, seq, artifact_type, event_time, acquired_at, source, location, sha256,
                chain_hash, integrity_status, last_verified_at, tags, suspicious, summary FROM evidence{w}
                ORDER BY case_id, seq LIMIT ? OFFSET ?""", args + [limit, offset]))
    for i in items:
        i["tags"] = jl(i["tags"], [])
    return {"total": total, "items": items}


@router.get("/evidence/{evidence_id}")
def evidence_one(evidence_id: str):
    with tx() as c:
        r = c.execute("SELECT * FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
    if not r:
        raise HTTPException(404, "evidence not found")
    r = dict(r)
    r["payload"], r["tags"] = jl(r["payload"], {}), jl(r["tags"], [])
    return r


@router.post("/evidence/{evidence_id}/verify")
def evidence_verify(evidence_id: str):
    try:
        return verify_record(evidence_id)
    except KeyError:
        raise HTTPException(404, "evidence not found")


@router.post("/cases/{case_id}/verify")
def case_verify(case_id: str):
    _case_or_404(case_id)
    return verify_case(case_id)


@router.get("/cases/{case_id}/integrity-history")
def integrity_history(case_id: str):
    _case_or_404(case_id)
    with tx() as c:
        out = rows(c.execute("SELECT * FROM integrity_checks WHERE case_id=? ORDER BY run_at DESC LIMIT 20", (case_id,)))
    for o in out:
        o["details"] = jl(o["details"], {})
    return out


@router.get("/cases/{case_id}/reconstruction")
def reconstruction(case_id: str):
    _case_or_404(case_id)
    return reconstruct(case_id, persist=False)


@router.post("/cases/{case_id}/reconstruct")
def reconstruct_persist(case_id: str):
    _case_or_404(case_id)
    return reconstruct(case_id, persist=True)


@router.get("/cases/{case_id}/timeline")
def timeline(case_id: str):
    _case_or_404(case_id)
    r = reconstruct(case_id)
    return {"case_id": case_id, "container_deleted": r["container_deleted"], "timeline": r["timeline"]}


@router.get("/cases/{case_id}/lineage")
def lineage(case_id: str):
    _case_or_404(case_id)
    return reconstruct(case_id)["lineage"]


@router.get("/cases/{case_id}/findings")
def findings(case_id: str):
    _case_or_404(case_id)
    r = reconstruct(case_id)
    return {"findings": r["findings"], "missing_evidence": r["missing_evidence"]}


@router.get("/cases/{case_id}/report.pdf")
def report(case_id: str):
    _case_or_404(case_id)
    from reports.pdf_report import build_pdf
    return Response(build_pdf(case_id), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{case_id}-forensic-report.pdf"'})
