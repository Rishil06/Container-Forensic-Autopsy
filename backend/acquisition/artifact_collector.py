"""Acquires artifacts Falco cannot: file contents/hashes of dropped files, and periodic `docker diff` snapshots.

Acquisition method: Docker API (get_archive == `docker cp`, diff). Limitations:
 * RACE: a short-lived file can be deleted before we copy it, or the container can vanish. Every failure is recorded
   as a forensic GAP - never silently skipped.
 * Files larger than MAX_FILE_CAPTURE_BYTES are not stored (a gap is recorded). Sensitive paths are hashed only.
 * `docker diff` has no per-change timestamps; snapshot time is the acquisition time.
"""
import hashlib
import io
import logging
import tarfile
import threading
import time

from docker.errors import APIError, NotFound

from app.config import settings
from app.timeutil import now_iso
from reconstruction.rules import PERSIST_PATHS, TMP_DIRS, sensitive_paths

log = logging.getLogger("agent.artifacts")
CAPTURE_PREFIXES = TMP_DIRS + PERSIST_PATHS + ("/root/", "/home/", "/opt/", "/usr/local/bin/", "/var/www/", "/srv/")
SKIP_PREFIXES = ("/proc/", "/sys/", "/dev/")
DEBOUNCE = 1.0


class ArtifactCollector(threading.Thread):
    def __init__(self, api, monitor):
        super().__init__(daemon=True, name="artifact-collector")
        self.api, self.monitor = api, monitor
        self.pending, self.seen_diff = {}, {}
        self.lock = threading.Lock()
        self._stopping = threading.Event()

    def stop(self):
        self._stopping.set()

    def on_file_event(self, cid, path, event_time):
        if path.startswith(SKIP_PREFIXES) or not path.startswith(CAPTURE_PREFIXES):
            return
        with self.lock:
            self.pending[(cid, path)] = {"due": time.time() + DEBOUNCE, "event_time": event_time}

    def run(self):
        next_snap = time.time() + settings.snapshot_interval
        while not self._stopping.is_set():
            now = time.time()
            with self.lock:
                due = [(k, v) for k, v in self.pending.items() if v["due"] <= now]
                for k, _ in due:
                    del self.pending[k]
            for (cid, path), v in due:
                try:
                    self.collect_file(cid, path, v["event_time"])
                except Exception as e:
                    self.api.gap(cid, "FILE_CONTENT", f"Unexpected error acquiring {path}: {e}")
            if now >= next_snap:
                for cid in self.monitor.running_ids():
                    try:
                        self.diff_snapshot(cid)
                    except Exception as e:
                        self.api.gap(cid, "FILE", f"docker diff snapshot failed: {e}")
                next_snap = now + settings.snapshot_interval
            time.sleep(0.25)

    def collect_file(self, cid, path, event_time):
        try:
            container = self.monitor.docker.containers.get(cid)
            stream, stat = container.get_archive(path)
        except NotFound as e:
            why = "container no longer exists" if "No such container" in str(e) else "file no longer present (deleted before acquisition - race)"
            self.api.gap(cid, "FILE_CONTENT", f"Could not acquire {path}: {why}", event_time)
            return
        except APIError as e:
            self.api.gap(cid, "FILE_CONTENT", f"Could not acquire {path}: {e}", event_time)
            return
        limit, buf, size = settings.max_file_capture_bytes, io.BytesIO(), 0
        for chunk in stream:
            size += len(chunk)
            if size > limit * 2 + 1_000_000:
                self.api.gap(cid, "FILE_CONTENT", f"{path} exceeds capture size limit ({limit} bytes); not stored", event_time)
                return
            buf.write(chunk)
        buf.seek(0)
        try:
            with tarfile.open(fileobj=buf) as tar:
                member = next((m for m in tar.getmembers() if m.isfile()), None)
                if member is None:
                    self.api.gap(cid, "FILE_CONTENT", f"{path} is not a regular file; content not captured", event_time)
                    return
                data = tar.extractfile(member).read()
                mode, mtime = oct(member.mode), member.mtime
        except tarfile.TarError as e:
            self.api.gap(cid, "FILE_CONTENT", f"Could not read archive for {path}: {e}", event_time)
            return
        sha = hashlib.sha256(data).hexdigest()
        attach = len(data) <= limit and not sensitive_paths(path)
        payload = {"path": path, "operation": "content", "size": len(data), "file_sha256": sha, "mode": mode, "mtime": mtime,
                   "acquired_via": "docker get_archive", "acquired_at": now_iso(), "content_stored": attach,
                   "note": None if attach else "hash only: file is sensitive or larger than the capture limit"}
        if not attach and len(data) > limit:
            self.api.gap(cid, "FILE_CONTENT", f"{path} ({len(data)} bytes) exceeds capture limit; SHA-256 recorded, content not stored", event_time)
        self.api.ingest(cid, "FILE_CONTENT", event_time, "artifact_collector", payload, data if attach else None)

    def diff_snapshot(self, cid, final=False):
        try:
            changes = self.monitor.docker.containers.get(cid).diff() or []
        except NotFound:
            if final:
                self.api.gap(cid, "FILE", "Final filesystem diff not possible: container already removed (race with deletion)")
            return
        except Exception as e:
            self.api.gap(cid, "FILE", f"Filesystem diff failed ({'final ' if final else ''}snapshot): {e}")
            return
        cur = {(c["Kind"], c["Path"]) for c in changes}
        new = cur - self.seen_diff.get(cid, set())
        self.seen_diff[cid] = cur
        if not new:
            return
        kinds = {0: "modified", 1: "added", 2: "deleted"}
        lst = [{"kind": kinds.get(k, str(k)), "path": p} for k, p in sorted(new, key=lambda x: x[1])]
        self.api.ingest(cid, "FILE", now_iso(), "docker_api", {
            "operation": "diff_snapshot", "final": final, "new_change_count": len(new), "total_change_count": len(cur),
            "new_changes": lst[:200], "time_note": "docker diff has no per-change timestamp; this is the snapshot time"})
