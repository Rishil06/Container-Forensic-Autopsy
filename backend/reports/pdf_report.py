"""Forensic investigation report (PDF). Runs a fresh integrity verification, then reconstructs from preserved evidence."""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from evidence.integrity import verify_case
from reconstruction.engine import reconstruct

INK, MUTED, RULE = colors.HexColor("#14212B"), colors.HexColor("#5B6B77"), colors.HexColor("#C9D2D8")
OK, BAD, WARN = colors.HexColor("#1F7A4D"), colors.HexColor("#B3261E"), colors.HexColor("#9A6A00")
MAX_TIMELINE, MAX_HASH_ROWS = 400, 500


def _styles():
    s = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=s["Title"], fontName="Helvetica-Bold", fontSize=20, textColor=INK, alignment=0, spaceAfter=4),
        "h": ParagraphStyle("h", parent=s["Heading2"], fontName="Helvetica-Bold", fontSize=12.5, textColor=INK, spaceBefore=12, spaceAfter=5),
        "b": ParagraphStyle("b", parent=s["BodyText"], fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK),
        "small": ParagraphStyle("s", parent=s["BodyText"], fontName="Helvetica", fontSize=7.5, leading=9.5, textColor=INK),
        "mono": ParagraphStyle("m", parent=s["BodyText"], fontName="Courier", fontSize=5.6, leading=7, textColor=INK),
        "muted": ParagraphStyle("mu", parent=s["BodyText"], fontName="Helvetica-Oblique", fontSize=8, textColor=MUTED, leading=11),
    }


def _p(t, st):
    return Paragraph(escape(str(t if t is not None else "-")), st)


def _table(data, widths, header=True, extra=None):
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E6ECEF"))]
    t.setStyle(TableStyle(style + (extra or [])))
    return t


def build_pdf(case_id: str) -> bytes:
    integ = verify_case(case_id)
    r = reconstruct(case_id, persist=True)
    st = _styles()
    c, img, stats = r["container"], r["image"], r["stats"]
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"Forensic report {case_id}", author="Container Forensic Autopsy")
    W = A4[0] - 36 * mm
    E = []

    E += [Paragraph("Container forensic investigation report", st["title"]),
          _p(f"Case {case_id}  |  generated {r['generated_at']}", st["muted"]), Spacer(1, 6)]

    verdict = "PASS" if integ["result"] == "PASS" else "FAIL"
    E.append(Paragraph("1. Investigation summary", st["h"]))
    hi = [f for f in r["findings"] if f["severity"] == "high"]
    summary = (f"Container <b>{escape(c.get('name') or c['container_id'][:12])}</b> "
               f"({'deleted at ' + escape(c['deleted_at']) if r['container_deleted'] else 'not observed as deleted'}). "
               f"{stats['evidence_total']} evidence records were preserved outside the container; {stats['suspicious_events']} are flagged suspicious. "
               f"{len(r['findings'])} finding(s) were produced, {len(hi)} high severity. "
               f"Evidence integrity verification: <b>{verdict}</b>. "
               f"All analysis in this report was read from the preserved evidence store, not from the (possibly deleted) container.")
    E += [Paragraph(summary, st["b"])]

    E.append(Paragraph("2. Container and image information", st["h"]))
    caps = c.get("capabilities") or {}
    rows_ = [["Container ID", c["container_id"]], ["Name", c.get("name")], ["Status", c.get("status")],
             ["Created", c.get("created_at")], ["Started", c.get("started_at")], ["Stopped", c.get("stopped_at")],
             ["Deleted", c.get("deleted_at") or "not observed"], ["Privileged", "yes" if c.get("privileged") else "no"],
             ["Added / dropped capabilities", f"{caps.get('add') or 'none'} / {caps.get('drop') or 'none'} (Docker default set otherwise)"],
             ["Image", (img or {}).get("name_tag") or c.get("image_ref")],
             ["Image ID", (img or {}).get("image_id") or "unavailable"],
             ["Image digest", (", ".join((img or {}).get("repo_digests") or []) + ("" if (img or {}).get("registry") else " (local content digest; no registry confirmed)")) if (img or {}).get("repo_digests") else "unavailable (not pulled from a registry)"],
             ["Registry", (img or {}).get("registry") or "unavailable"],
             ["Build revision / source", f"{(img or {}).get('build_revision') or 'unavailable'} / {(img or {}).get('build_source') or 'unavailable'}"]]
    E.append(_table([[_p(a, st["small"]), _p(b, st["small"])] for a, b in rows_], [W * 0.27, W * 0.73], header=False))
    env = c.get("env_redacted") or {}
    if env:
        E += [Spacer(1, 4), _p("Environment (secret values redacted before storage): " + ", ".join(f"{k}={v}" for k, v in env.items())[:900], st["small"])]

    E.append(Paragraph("3. Captured artifacts", st["h"]))
    E.append(_table([[_p("Artifact type", st["small"]), _p("Records", st["small"])]] +
                    [[_p(k, st["small"]), _p(v, st["small"])] for k, v in sorted(stats["by_type"].items())], [W * 0.5, W * 0.2]))

    E.append(Paragraph("4. Suspicious findings", st["h"]))
    if r["findings"]:
        data = [[_p(x, st["small"]) for x in ("Severity", "Basis", "Finding", "Technique", "Evidence")]]
        for f in r["findings"]:
            data.append([_p(f["severity"], st["small"]), _p(f["kind"], st["small"]),
                         Paragraph(f"<b>{escape(f['title'])}</b><br/>{escape(f['description'])}", st["small"]),
                         _p(f.get("technique") or "-", st["small"]),
                         _p(", ".join(e[:8] for e in f["supporting_evidence"][:6]) + (" ..." if len(f["supporting_evidence"]) > 6 else ""), st["small"])])
        E.append(_table(data, [W * 0.09, W * 0.11, W * 0.47, W * 0.17, W * 0.16]))
        E.append(_p("OBSERVED = present in preserved evidence. INFERRED = analytical conclusion that must be verified by an analyst.", st["muted"]))
    else:
        E.append(_p("No findings.", st["b"]))

    E.append(Paragraph("5. Attack timeline", st["h"]))
    tl = r["timeline"]
    data = [[_p(x, st["small"]) for x in ("Time (UTC)", "Type", "Event", "Source", "Hash")]]
    ex = []
    for i, t in enumerate(tl[:MAX_TIMELINE], start=1):
        data.append([_p(t["time"].replace("T", " ").replace("Z", ""), st["small"]), _p(t["type"], st["small"]),
                     _p(("[!] " if t["suspicious"] else "") + t["summary"], st["small"]), _p(t["source"], st["small"]),
                     _p(t["sha256"][:10], st["mono"])])
        if t["suspicious"]:
            ex.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#FBEDEC")))
    E.append(_table(data, [W * 0.19, W * 0.1, W * 0.5, W * 0.1, W * 0.11], extra=ex))
    if len(tl) > MAX_TIMELINE:
        E.append(_p(f"Timeline truncated: showing {MAX_TIMELINE} of {len(tl)} events. The dashboard and API provide the full timeline.", st["muted"]))

    E.append(Paragraph("6. Missing evidence and collection gaps", st["h"]))
    if r["missing_evidence"]:
        E.append(_table([[_p("Source", st["small"]), _p("Artifact", st["small"]), _p("Description", st["small"])]] +
                        [[_p(m["source"], st["small"]), _p(m["artifact_type"], st["small"]), _p(m["description"], st["small"])]
                         for m in r["missing_evidence"]], [W * 0.12, W * 0.16, W * 0.72]))
    else:
        E.append(_p("No gaps recorded or inferred.", st["b"]))

    E.append(PageBreak())
    E.append(Paragraph("7. Evidence integrity results", st["h"]))
    col = OK if verdict == "PASS" else BAD
    E.append(Paragraph(f"Overall result: <font color='{col.hexval()}'><b>{verdict}</b></font> &nbsp; verified at {escape(integ['run_at'])}. "
                       f"Hash chain intact: {integ['chain_ok']}. Chain head matches case record: {integ['head_ok']}. "
                       f"Verified {integ['counts']['VERIFIED']}, tampered {integ['counts']['TAMPERED']}, missing {integ['counts']['MISSING']}.", st["b"]))
    for pb in integ["problems"]:
        E.append(_p("Problem: " + pb, st["small"]))
    E.append(Paragraph("8. SHA-256 verification details", st["h"]))
    E.append(_p("Each record was re-read from the evidence store, re-hashed with SHA-256 and compared with the hash in the manifest and the database.", st["muted"]))
    data = [[_p(x, st["small"]) for x in ("#", "Evidence", "Type", "SHA-256", "Status")]]
    ex = []
    for i, rec in enumerate(integ["records"][:MAX_HASH_ROWS], start=1):
        data.append([_p(rec["seq"], st["small"]), _p(rec["evidence_id"][:8], st["mono"]), _p(rec["artifact_type"], st["small"]),
                     _p(rec["sha256"], st["mono"]), _p(rec["status"], st["small"])])
        if rec["status"] != "VERIFIED":
            ex.append(("TEXTCOLOR", (4, i), (4, i), BAD))
    E.append(_table(data, [W * 0.06, W * 0.12, W * 0.12, W * 0.55, W * 0.15], extra=ex))
    if len(integ["records"]) > MAX_HASH_ROWS:
        E.append(_p(f"Showing {MAX_HASH_ROWS} of {len(integ['records'])} records; the manifest in the evidence store lists all.", st["muted"]))

    E.append(Paragraph("9. Limitations", st["h"]))
    E.append(_p("Falco observes system calls; it does not capture file contents or hashes (the collector does, and failures are listed as gaps). "
                "Events occurring before monitoring started, or while the agent was down, are not available. A SHA-256 hash chain makes tampering "
                "detectable, it does not make evidence immutable; immutability needs storage-level controls: in AWS mode, evidence and manifest entries are written to a versioned S3 bucket with Object Lock retention and the collector credentials are denied delete rights; in local mode there is no such protection. Timestamps are recorded in UTC and depend on host clock accuracy; hash verification protects integrity, not timestamp accuracy. "
                "Findings marked INFERRED are analytical conclusions, not observed facts.", st["small"]))

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"{case_id}  |  Container Forensic Autopsy")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {d.page}")
        canvas.restoreState()

    doc.build(E, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
