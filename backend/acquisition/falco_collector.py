"""Tails Falco's JSON output and turns each FORENSIC rule hit into an evidence event.

Acquisition method: Falco (kernel syscalls). Limitations:
 * Falco sees syscalls only. It does not hash or read file contents (artifact_collector does).
 * DNS appears only as connections to port 53 (no query names without a DNS-logging sidecar).
 * A failed open() (e.g. permission denied) has no fd, so file-open rules do not fire; the *command line* is still captured.
 * Events from before the agent started are not read: the agent seeks to the end of the file on first run.
"""
import json
import logging
import os
import re
import threading
import time

from app.config import settings

log = logging.getLogger("agent.falco")


def _i(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _s(v):
    return None if v in (None, "", "<NA>") else str(v)


def normalize(ev: dict):
    """Falco JSON event -> (artifact_type, payload) or None if it is not one of our rules."""
    rule, f = ev.get("rule", ""), ev.get("output_fields") or {}
    base = {"rule": rule, "falco_priority": ev.get("priority"), "container_name_at_capture": _s(f.get("container.name")),
            "image_at_capture": _s(f.get("container.image.repository"))}
    if rule == "FORENSIC Process Executed":
        return "PROCESS", {**base, "pid": _i(f.get("proc.pid")), "ppid": _i(f.get("proc.ppid")), "name": _s(f.get("proc.name")),
                           "exe": _s(f.get("proc.exepath")), "cmdline": _s(f.get("proc.cmdline")), "uid": _i(f.get("user.uid")),
                           "user": _s(f.get("user.name")), "parent_name": _s(f.get("proc.pname")),
                           "parent_cmdline": _s(f.get("proc.pcmdline"))}
    if rule in ("FORENSIC Outbound Connection", "FORENSIC Inbound Connection"):
        out = rule.startswith("FORENSIC Outbound")
        client, server = (_s(f.get("fd.cip")), _i(f.get("fd.cport"))), (_s(f.get("fd.sip")), _i(f.get("fd.sport")))
        return "NETWORK", {**base, "pid": _i(f.get("proc.pid")), "proc_name": _s(f.get("proc.name")),
                           "cmdline": _s(f.get("proc.cmdline")), "direction": "outbound" if out else "inbound",
                           "proto": _s(f.get("fd.l4proto")), "src_ip": client[0], "src_port": client[1],
                           "dst_ip": server[0], "dst_port": server[1]}
    if rule in ("FORENSIC File Write", "FORENSIC File Delete", "FORENSIC File Rename", "FORENSIC Sensitive File Read"):
        op = {"FORENSIC File Delete": "delete", "FORENSIC File Rename": "rename", "FORENSIC Sensitive File Read": "read"}.get(rule)
        path = _s(f.get("fd.name")) or _s(f.get("fs.path.name"))
        if not path:
            m = re.search(r"(?:path|name|oldpath)=(\S+)", str(f.get("evt.args", "")))
            path = m.group(1) if m else None
        if op is None:
            op = "create" if "O_CREAT" in str(f.get("evt.arg.flags", "")) else "write"
        return "FILE", {**base, "pid": _i(f.get("proc.pid")), "proc_name": _s(f.get("proc.name")),
                        "cmdline": _s(f.get("proc.cmdline")), "path": path, "operation": op,
                        "flags": _s(f.get("evt.arg.flags")), "raw_args": _s(f.get("evt.args"))}
    return None


class FalcoCollector(threading.Thread):
    def __init__(self, api, monitor, artifacts):
        super().__init__(daemon=True, name="falco-collector")
        self.api, self.monitor, self.artifacts = api, monitor, artifacts
        self.path = settings.falco_log
        self.state_file = settings.runtime_dir / "falco_offset.json"
        self._stopping = threading.Event()
        self._gap_seen = {}
        self.counters = {"lines": 0, "ingested": 0, "dropped_unmonitored": 0, "parse_errors": 0}

    def stop(self):
        self._stopping.set()

    def _load_state(self, inode):
        try:
            st = json.loads(self.state_file.read_text())
            return st["offset"] if st["inode"] == inode else 0
        except Exception:
            return None

    def _save_state(self, inode, off):
        try:
            self.state_file.write_text(json.dumps({"inode": inode, "offset": off}))
        except OSError:
            pass

    def run(self):
        warned = 0
        while not self.path.exists() and not self._stopping.is_set():
            if time.time() - warned > 30:
                log.warning("Falco output %s not found yet - is Falco running? (scripts/start_falco.sh)", self.path)
                warned = time.time()
            time.sleep(1)
        while not self._stopping.is_set():
            try:
                self._tail()
            except Exception:
                log.exception("falco tail error; retrying")
                time.sleep(2)

    def _tail(self):
        with open(self.path, "rb") as fh:
            inode = os.fstat(fh.fileno()).st_ino
            off = self._load_state(inode)
            fh.seek(0, os.SEEK_END) if off is None else fh.seek(min(off, os.fstat(fh.fileno()).st_size))
            n = 0
            while not self._stopping.is_set():
                pos = fh.tell()
                line = fh.readline()
                if not line or not line.endswith(b"\n"):
                    fh.seek(pos)
                    self._save_state(inode, pos)
                    time.sleep(0.2)
                    st = os.stat(self.path)
                    if st.st_ino != inode or st.st_size < pos:   # rotated / truncated
                        log.info("Falco log rotated, reopening")
                        return
                    continue
                self.handle_line(line.decode("utf-8", "replace"))
                n += 1
                if n % 50 == 0:
                    self._save_state(inode, fh.tell())

    def handle_line(self, line: str):
        self.counters["lines"] += 1
        try:
            ev = json.loads(line)
        except ValueError:
            self.counters["parse_errors"] += 1
            self.api.gap(None, "PROCESS", f"Unparseable Falco output line ({line[:120]!r})")
            return
        if not str(ev.get("rule", "")).startswith("FORENSIC"):
            return
        f = ev.get("output_fields") or {}
        short = _s(f.get("container.id"))
        if not short or short == "host":
            return
        norm = normalize(ev)
        if not norm:
            return
        full = self.monitor.resolve(short)
        if not full:
            if self.monitor.is_ignored(short):
                self.counters["dropped_unmonitored"] += 1
                return
            now = time.time()
            if now - self._gap_seen.get(short, 0) > 60:   # one gap record per container per minute, not per event
                self._gap_seen[short] = now
                self.api.gap(None, norm[0], f"Falco event for container {short} could not be matched to a known container "
                                            f"(already deleted, or created before monitoring). Events are being lost for it.")
            return
        typ, payload = norm
        self.api.ingest(full, typ, ev.get("time"), "falco", payload)
        self.counters["ingested"] += 1
        if typ == "FILE" and payload.get("operation") in ("create", "write", "rename") and payload.get("path"):
            self.artifacts.on_file_event(full, payload["path"], ev.get("time"))
