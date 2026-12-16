"""Container / image / case registry. Metadata is retained after container deletion."""
from datetime import datetime, timezone

from app.db import jd, tx
from app.timeutil import now_iso, norm_iso, parse_ts
from evidence.redaction import redact_env, redact_obj


def make_case_id(container_id: str, when: str | None = None) -> str:
    dt = parse_ts(when) if when else datetime.now(timezone.utc)
    return f"CASE-{dt:%Y%m%d}-{container_id[:8].upper()}"


def resolve_container_id(q: str):
    """Full id from a full id or unique prefix (Falco reports 12-char ids)."""
    if not q or len(q) < 6:
        return None
    with tx() as c:
        r = c.execute("SELECT container_id FROM containers WHERE container_id LIKE ? LIMIT 2", (q.lower() + "%",)).fetchall()
    return r[0]["container_id"] if len(r) == 1 else None


def upsert_container(meta: dict) -> dict:
    cid = meta["container_id"]
    now = now_iso()
    img = meta.get("image") or {}
    with tx() as c:
        if img.get("image_id"):
            c.execute(
                """INSERT INTO images(image_id,name_tag,repo_tags,repo_digests,registry,created_at,labels,build_revision,
                   build_source,provenance_note,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(image_id) DO UPDATE SET name_tag=COALESCE(excluded.name_tag,name_tag),
                   repo_tags=COALESCE(excluded.repo_tags,repo_tags), repo_digests=COALESCE(excluded.repo_digests,repo_digests),
                   registry=COALESCE(excluded.registry,registry)""",
                (img["image_id"], img.get("name_tag"), jd(img.get("repo_tags")), jd(img.get("repo_digests")),
                 img.get("registry"), norm_iso(img.get("created_at")), jd(redact_obj(img.get("labels"))),
                 img.get("build_revision"), img.get("build_source"),
                 img.get("provenance_note"), now))
        row = c.execute("SELECT case_id FROM containers WHERE container_id=?", (cid,)).fetchone()
        vals = dict(
            name=meta.get("name"), image_id=img.get("image_id"), image_ref=meta.get("image_ref") or img.get("name_tag"),
            status=meta.get("status"), created_at=norm_iso(meta.get("created_at")), started_at=norm_iso(meta.get("started_at")),
            stopped_at=norm_iso(meta.get("stopped_at")), deleted_at=norm_iso(meta.get("deleted_at")),
            exit_code=meta.get("exit_code"),
            privileged=None if meta.get("privileged") is None else int(bool(meta["privileged"])),
            capabilities=jd(meta.get("capabilities")), mounts=jd(redact_obj(meta.get("mounts"))),
            env_redacted=jd(redact_env(meta["env"])) if meta.get("env") is not None else None,
            config=jd(redact_obj(meta.get("config"))))
        if row is None:
            case_id = make_case_id(cid, vals["created_at"] or now)
            c.execute("INSERT INTO cases(case_id,container_id,opened_at,status) VALUES(?,?,?,'OPEN')", (case_id, cid, now))
            cols = ["container_id", "case_id", "first_seen", "last_seen"] + list(vals)
            c.execute(f"INSERT INTO containers({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                      [cid, case_id, now, now] + list(vals.values()))
        else:
            case_id = row["case_id"]
            sets = ",".join(f"{k}=COALESCE(?,{k})" for k in vals)
            c.execute(f"UPDATE containers SET {sets}, last_seen=? WHERE container_id=?", list(vals.values()) + [now, cid])
        if vals["deleted_at"]:
            c.execute("UPDATE cases SET status='CONTAINER_DELETED' WHERE case_id=? AND status='OPEN'", (case_id,))
    return {"container_id": cid, "case_id": case_id}


def lookup(q: str):
    """Find a case from a case id, full/partial container id, or container name."""
    q = (q or "").strip()
    if not q:
        return None
    with tx() as c:
        r = c.execute("SELECT case_id,container_id FROM cases WHERE case_id LIKE ? ORDER BY opened_at DESC LIMIT 1", (q.upper() + "%",)).fetchone()
        if not r:
            r = c.execute("SELECT case_id,container_id FROM containers WHERE container_id LIKE ? ORDER BY first_seen DESC LIMIT 1",
                          (q.lower() + "%",)).fetchone()
        if not r:
            r = c.execute("SELECT case_id,container_id FROM containers WHERE name=? ORDER BY first_seen DESC LIMIT 1", (q,)).fetchone()
    return dict(r) if r else None
