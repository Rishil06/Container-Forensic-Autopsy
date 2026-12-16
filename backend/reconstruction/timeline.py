"""Builds the chronological timeline from preserved evidence. Original timestamps and sources are never altered."""
from reconstruction.rules import category


def build_timeline(events: list) -> list:
    out = []
    for e in sorted(events, key=lambda x: (x["time"], x["seq"])):
        out.append({
            "evidence_id": e["evidence_id"], "seq": e["seq"], "time": e["time_iso"], "acquired_at": e["acquired_at"],
            "type": e["type"], "category": category(e["type"]), "summary": e["summary"], "source": e["source"],
            "tags": e["tags"], "suspicious": e["suspicious"], "integrity": e["integrity"], "sha256": e["sha256"],
            "pid": e["payload"].get("pid"),
        })
    return out
