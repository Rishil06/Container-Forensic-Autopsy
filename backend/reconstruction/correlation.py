"""Correlates events (container id, pid/ppid relationships, time) and produces findings.

Every finding is labelled:
  OBSERVED  - directly present in preserved evidence
  INFERRED  - analytical conclusion drawn from several observations (may be wrong; verify)
"""
import bisect
import re
import uuid
from collections import defaultdict

from reconstruction.rules import SENSITIVE_RE, sensitive_paths

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
URL_RE = re.compile(r"https?://[^\s'\"]+")
OUT_RE = re.compile(r"(?:\s-o\s+|\s-O\s+|--output[= ]|--output-document[= ])(\S+)")
NON_EXEC_TOOLS = {"chmod", "chown", "chgrp", "cat", "ls", "rm", "cp", "mv", "stat", "head", "tail", "sha256sum", "md5sum", "file"}
_NS = uuid.UUID("6f1f4e0e-0000-4000-8000-00000000f0a5")


class ProcessIndex:
    """Maps (pid, time) -> the process execution event that owned that pid at that time."""

    def __init__(self, events):
        self.nodes = [e for e in events if e["type"] == "PROCESS"]
        self.by_pid = defaultdict(list)
        for n in sorted(self.nodes, key=lambda x: x["time"]):
            self.by_pid[n["payload"].get("pid")].append(n)
        self.times = {pid: [n["time"] for n in lst] for pid, lst in self.by_pid.items()}

    def owner(self, pid, when):
        lst = self.by_pid.get(pid)
        if not lst:
            return None
        i = bisect.bisect_right(self.times[pid], when) - 1
        return lst[i] if i >= 0 else None

    def parent(self, node):
        return self.owner(node["payload"].get("ppid"), node["time"]) if node["payload"].get("ppid") else None

    def tree(self):
        out = []
        for n in sorted(self.nodes, key=lambda x: (x["time"], x["seq"])):
            par = self.parent(n)
            if par is n:
                par = None
            p = n["payload"]
            out.append({"evidence_id": n["evidence_id"], "pid": p.get("pid"), "ppid": p.get("ppid"),
                        "name": p.get("name"), "cmdline": p.get("cmdline"), "uid": p.get("uid"), "time": n["time_iso"],
                        "parent_evidence_id": par["evidence_id"] if par else None,
                        "parent_observed": par is not None, "tags": n["tags"]})
        return out


def _finding(case_id, key, kind, severity, title, description, support, events_by_id, technique=None):
    times = sorted(events_by_id[i]["time"] for i in support if i in events_by_id)
    return {"finding_id": str(uuid.uuid5(_NS, f"{case_id}:{key}")), "kind": kind, "severity": severity, "title": title,
            "description": description, "technique": technique, "supporting_evidence": list(dict.fromkeys(support)),
            "first_time": times[0].isoformat().replace("+00:00", "Z") if times else None,
            "last_time": times[-1].isoformat().replace("+00:00", "Z") if times else None}


def analyze(case_id, events, container, recorded_gaps):
    ev = {e["evidence_id"]: e for e in events}
    idx = ProcessIndex(events)
    F = []
    procs = [e for e in events if e["type"] == "PROCESS"]
    nets = [e for e in events if e["type"] == "NETWORK"]
    files = [e for e in events if e["type"] in ("FILE", "FILE_CONTENT")]

    # 1. shells
    shells = [e for e in procs if "SHELL" in e["tags"]]
    if shells:
        cmds = "; ".join(dict.fromkeys(e["payload"].get("cmdline", "") for e in shells))[:300]
        F.append(_finding(case_id, "shell", "OBSERVED", "medium", f"Shell executed inside container ({len(shells)} time(s))",
                          f"A shell process was started in the container. Commands: {cmds}. A shell is not malicious by itself "
                          f"(it may be legitimate administration).", [e["evidence_id"] for e in shells], ev, "T1059.004 Unix Shell"))

    # 2. downloads + 3. downloaded file executed
    for d in [e for e in procs if "DOWNLOAD_TOOL" in e["tags"]]:
        cmd = d["payload"].get("cmdline", "")
        url = (URL_RE.findall(cmd) or ["(url not in command line)"])[0]
        F.append(_finding(case_id, f"dl:{d['evidence_id']}", "OBSERVED", "high", f"Download tool executed: {d['payload'].get('name')}",
                          f"Command line: {cmd}. Remote resource requested: {url}.", [d["evidence_id"]], ev, "T1105 Ingress Tool Transfer"))
        cands = set(OUT_RE.findall(cmd))
        support = [d["evidence_id"]]
        for f in files:
            if f["payload"].get("pid") == d["payload"].get("pid") and 0 <= (f["time"] - d["time"]).total_seconds() <= 15 \
                    and f["payload"].get("operation") in ("create", "write"):
                cands.add(f["payload"].get("path"))
                support.append(f["evidence_id"])
        for c in sorted(x for x in cands if x):
            execs = [later for later in procs
                     if later["time"] > d["time"] and later is not d and c in (later["payload"].get("cmdline") or "")
                     and later["payload"].get("name") not in NON_EXEC_TOOLS]
            if execs:
                F.append(_finding(case_id, f"dlexec:{d['evidence_id']}:{c}", "INFERRED", "high",
                                  f"Downloaded file executed: {c}",
                                  f"{d['payload'].get('name')} fetched {url}; file {c} was written and later used in "
                                  f"{len(execs)} command(s), first: '{execs[0]['payload'].get('cmdline')}'. "
                                  f"Conclusion: the downloaded content was executed.",
                                  support + [x["evidence_id"] for x in execs], ev, "T1105 / T1204 User Execution"))

    # 4. sensitive paths
    sens = defaultdict(list)
    for e in procs + files:
        if "SENSITIVE_PATH" in e["tags"]:
            txt = e["payload"].get("cmdline") or e["payload"].get("path") or ""
            for p in sensitive_paths(txt):
                sens[p].append(e["evidence_id"])
    for p, ids in sens.items():
        F.append(_finding(case_id, f"sens:{p}", "OBSERVED", "high", f"Sensitive path referenced: {p}",
                          f"A process command line or file operation referenced {p}. Access success is shown only where a file-open "
                          f"event (not only a command line) is present.", ids, ev, "T1552.001 Credentials In Files"))

    # 5. privilege escalation
    for e in [x for x in procs if "PRIV_ESC" in x["tags"]]:
        F.append(_finding(case_id, f"priv:{e['evidence_id']}", "OBSERVED", "high", "Privilege-related command executed",
                          f"Command: {e['payload'].get('cmdline')}", [e["evidence_id"]], ev, "T1548 Abuse Elevation Control"))

    # 6. reverse-shell-style pattern (inferred)
    outbound = [n for n in nets if n["payload"].get("direction") == "outbound"]
    seen = set()
    for n in outbound:
        owner = idx.owner(n["payload"].get("pid"), n["time"])
        if owner and ("SHELL" in owner["tags"] or "DEV_TCP" in owner["tags"] or "NETCAT_EXEC" in owner["tags"]):
            if owner["evidence_id"] in seen:
                continue
            seen.add(owner["evidence_id"])
            conns = [x for x in outbound if idx.owner(x["payload"].get("pid"), x["time"]) is owner]
            dests = ", ".join(sorted({f"{x['payload'].get('dst_ip')}:{x['payload'].get('dst_port')}" for x in conns}))
            F.append(_finding(case_id, f"rev:{owner['evidence_id']}", "INFERRED", "high",
                              "Reverse-shell-style connection pattern",
                              f"A shell/network-tool process ('{owner['payload'].get('cmdline')}') opened outbound connection(s) to {dests}. "
                              f"This pattern is consistent with a reverse shell, but the payload exchanged is NOT captured, so it is an "
                              f"inference, not a proven fact.", [owner["evidence_id"]] + [x["evidence_id"] for x in conns], ev,
                              "T1059 / T1071 Application Layer Protocol"))
    for e in procs:
        if ("DEV_TCP" in e["tags"] or "NETCAT_EXEC" in e["tags"]) and e["evidence_id"] not in seen:
            F.append(_finding(case_id, f"revp:{e['evidence_id']}", "INFERRED", "medium", "Network-capable shell construct used",
                              f"Command '{e['payload'].get('cmdline')}' uses a shell network redirection or a netcat-style execute option.",
                              [e["evidence_id"]], ev, "T1059"))

    # 7. unusual ports + connection summary
    bd = defaultdict(list)
    for n in outbound:
        if "BACKDOOR_PORT" in n["tags"]:
            bd[f"{n['payload'].get('dst_ip')}:{n['payload'].get('dst_port')}"].append(n["evidence_id"])
    for dest, ids in bd.items():
        F.append(_finding(case_id, f"port:{dest}", "OBSERVED", "medium", f"Outbound connection to commonly abused port ({dest})",
                          f"{len(ids)} outbound connection event(s) to {dest}.", ids, ev, "T1571 Non-Standard Port"))
    if outbound:
        dest_count = defaultdict(list)
        for n in outbound:
            dest_count[f"{n['payload'].get('dst_ip')}:{n['payload'].get('dst_port')}"].append(n["evidence_id"])
        F.append(_finding(case_id, "outbound", "OBSERVED", "low", f"Outbound connections observed ({len(outbound)})",
                          "Destinations: " + ", ".join(f"{d} x{len(i)}" for d, i in dest_count.items()),
                          [n["evidence_id"] for n in outbound], ev))

    # 8. file based
    for tag, sev, title, tech in (("HIDDEN_FILE", "medium", "Hidden file created in temporary directory", "T1564.001 Hidden Files"),
                                  ("PERSISTENCE_PATH", "high", "File written to a persistence location", "T1053 / T1098"),
                                  ("LOG_DELETION", "high", "Log file deleted", "T1070.002 Clear Linux Logs")):
        hits = [f for f in files if tag in f["tags"]]
        if hits:
            F.append(_finding(case_id, tag, "OBSERVED", sev, title, "Paths: " + ", ".join(dict.fromkeys(h["payload"].get("path", "") for h in hits)),
                              [h["evidence_id"] for h in hits], ev, tech))
    ex = [e for e in procs if "EXEC_FROM_TMP" in e["tags"]]
    if ex:
        F.append(_finding(case_id, "exectmp", "OBSERVED", "high", "Program or script executed from a temporary directory",
                          "Commands: " + "; ".join(dict.fromkeys(e["payload"].get("cmdline", "") for e in ex)),
                          [e["evidence_id"] for e in ex], ev, "T1059 / T1036"))

    # 9. lifecycle
    if container.get("deleted_at"):
        dest = [e for e in events if e["type"] == "LIFECYCLE" and e["payload"].get("action") == "destroy"]
        F.append(_finding(case_id, "deleted", "OBSERVED", "info", "Container deleted - investigation performed from preserved evidence",
                          f"Container removed at {container['deleted_at']}. All data in this analysis was read from the evidence store, not from Docker.",
                          [e["evidence_id"] for e in dest], ev))
    F.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["first_time"] or ""))

    # ---- missing evidence ----
    missing = [{"source": "recorded", "artifact_type": g["artifact_type"], "time": g["occurred_at"], "description": g["reason"]}
               for g in recorded_gaps]
    types = {e["type"] for e in events}
    acts = {e["payload"].get("action") for e in events if e["type"] == "LIFECYCLE"}
    if "PROCESS" not in types:
        missing.append({"source": "inferred", "artifact_type": "PROCESS", "time": None,
                        "description": "No process-execution evidence exists. Falco may not have been running or connected to the agent."})
    if "CONFIG" not in types:
        missing.append({"source": "inferred", "artifact_type": "CONFIG", "time": None, "description": "No container configuration snapshot was preserved."})
    if "create" not in acts:
        missing.append({"source": "inferred", "artifact_type": "LIFECYCLE", "time": None,
                        "description": "No 'create' event observed: the container may have existed before monitoring started."})
    if container.get("deleted_at") and "destroy" not in acts:
        missing.append({"source": "inferred", "artifact_type": "LIFECYCLE", "time": None,
                        "description": "Container is marked deleted but no 'destroy' lifecycle event was preserved."})
    if container.get("deleted_at") and "die" not in acts:
        missing.append({"source": "inferred", "artifact_type": "LIFECYCLE", "time": None,
                        "description": "No 'die' (process exit) event was preserved: the exit time and exit code are unknown."})
    if not container.get("deleted_at"):
        missing.append({"source": "inferred", "artifact_type": "LIFECYCLE", "time": None,
                        "description": "Container deletion has not been observed (it may still exist)."})
    for d in [e for e in procs if "DOWNLOAD_TOOL" in e["tags"]]:
        if not any(f["type"] == "FILE_CONTENT" for f in files):
            missing.append({"source": "inferred", "artifact_type": "FILE_CONTENT", "time": d["time_iso"],
                            "description": f"A download tool ran ({d['payload'].get('cmdline')}) but no downloaded file content was acquired."})
            break
    bad = [e for e in events if e["integrity"] != "VERIFIED"]
    if bad:
        missing.append({"source": "inferred", "artifact_type": "INTEGRITY", "time": None,
                        "description": f"{len(bad)} evidence record(s) failed the hash check on load and must not be trusted."})
    return {"findings": F, "missing": missing, "process_tree": idx.tree(), "index": idx}
