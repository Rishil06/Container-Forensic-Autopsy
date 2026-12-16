"""Docker Engine API monitor: lifecycle events, container + image metadata, configuration snapshots.

Acquisition method: Docker API (NOT Falco). Limitations:
 * Events are only seen while this agent runs. On start we back-fill with `docker ps -a` and flag the unknown history.
 * RepoDigests is empty for locally built images -> registry/digest are recorded as unavailable, never invented.
"""
import logging
import threading
import time

import docker
from docker.errors import APIError, NotFound

from app.config import settings
from app.timeutil import iso, norm_iso, now_iso, parse_ts

log = logging.getLogger("agent.docker")
INTERESTING = {"create", "start", "die", "stop", "kill", "destroy", "pause", "unpause", "oom", "restart", "rename",
               "exec_create", "exec_start", "exec_die", "commit", "export"}


def registry_of(image_attrs):
    """Only an EXPLICIT registry host in the reference counts. A bare name ('alpine@sha256:..') and a locally built image
    can look identical, so a registry is never assumed."""
    for ref in (image_attrs.get("RepoDigests") or []) + (image_attrs.get("RepoTags") or []):
        first = ref.split("/")[0]
        if "/" in ref and ("." in first or ":" in first or first == "localhost"):
            return first
    return None


class DockerMonitor:
    def __init__(self, api):
        self.docker = docker.from_env()
        self.api = api
        self.known = {}          # full container id -> {"name":..., "running": bool}
        self.ignored = set()
        self.lock = threading.Lock()
        self.artifacts = None    # set by agent
        self._stop = threading.Event()

    # ---------- policy ----------
    def should_monitor(self, ci) -> bool:
        cfg = ci.get("Config") or {}
        labels = cfg.get("Labels") or {}
        image = cfg.get("Image") or ""
        if image.startswith("falcosecurity/") or labels.get("forensic.ignore") == "true":
            return False
        if settings.monitor_mode == "labeled" and labels.get("forensic.monitor") != "true":
            return False
        return True

    # ---------- metadata ----------
    def image_info(self, ci):
        try:
            img = self.docker.images.get(ci["Image"]).attrs
        except (NotFound, APIError):
            return {"image_id": ci["Image"], "name_tag": (ci.get("Config") or {}).get("Image"),
                    "provenance_note": "image object no longer available when inspected"}
        labels = (img.get("Config") or {}).get("Labels") or {}
        digests = img.get("RepoDigests") or []
        return {"image_id": img["Id"], "name_tag": (img.get("RepoTags") or [(ci.get("Config") or {}).get("Image")])[0],
                "repo_tags": img.get("RepoTags") or [], "repo_digests": digests, "registry": registry_of(img),
                "created_at": img.get("Created"), "labels": labels,
                "build_revision": labels.get("org.opencontainers.image.revision"),
                "build_source": labels.get("org.opencontainers.image.source"),
                "provenance_note": ("Registry NOT confirmed: the reference has no registry host (local build or implied Docker Hub)"
                                    if digests and not registry_of(img) else None if digests else
                                    "No registry digest: image was built locally or not pulled from a registry")}

    def meta_from_inspect(self, ci, status=None):
        hc, cfg, st = ci.get("HostConfig") or {}, ci.get("Config") or {}, ci.get("State") or {}
        nets = (ci.get("NetworkSettings") or {}).get("Networks") or {}
        return {
            "container_id": ci["Id"], "name": ci["Name"].lstrip("/"), "image": self.image_info(ci),
            "image_ref": cfg.get("Image"), "status": status or st.get("Status"), "created_at": ci.get("Created"),
            "started_at": st.get("StartedAt"), "stopped_at": st.get("FinishedAt"),
            "exit_code": st.get("ExitCode") if st.get("Status") in ("exited", "dead") else None,
            "privileged": hc.get("Privileged"), "capabilities": {"add": hc.get("CapAdd"), "drop": hc.get("CapDrop")},
            "mounts": [{"type": m.get("Type"), "source": m.get("Source"), "destination": m.get("Destination"),
                        "mode": m.get("Mode"), "rw": m.get("RW")} for m in ci.get("Mounts") or []],
            "env": cfg.get("Env") or [],
            "config": {"entrypoint": cfg.get("Entrypoint"), "cmd": cfg.get("Cmd"), "user": cfg.get("User") or "root (default)",
                       "working_dir": cfg.get("WorkingDir"), "labels": cfg.get("Labels"), "network_mode": hc.get("NetworkMode"),
                       "pid_mode": hc.get("PidMode"), "readonly_rootfs": hc.get("ReadonlyRootfs"),
                       "security_opt": hc.get("SecurityOpt"), "restart_policy": (hc.get("RestartPolicy") or {}).get("Name"),
                       "networks": {k: {"ip": v.get("IPAddress"), "gateway": v.get("Gateway")} for k, v in nets.items()},
                       "exposed_ports": list((cfg.get("ExposedPorts") or {}).keys())},
        }

    def register(self, cid_or_name, status=None):
        try:
            ci = self.docker.api.inspect_container(cid_or_name)
        except (NotFound, APIError):
            return None
        cid = ci["Id"]
        if not self.should_monitor(ci):
            self.ignored.add(cid)
            return None
        self.api.upsert_container(self.meta_from_inspect(ci, status))
        with self.lock:
            self.known.setdefault(cid, {"name": ci["Name"].lstrip("/")})["running"] = bool((ci.get("State") or {}).get("Running"))
        return ci

    def resolve(self, short_id):
        """Falco gives a 12-char id. Returns the full id of a monitored container, registering it on demand."""
        with self.lock:
            for full in self.known:
                if full.startswith(short_id):
                    return full
            if any(i.startswith(short_id) for i in self.ignored):
                return None
        ci = self.register(short_id)
        return ci["Id"] if ci else None

    def is_ignored(self, short_id):
        return any(i.startswith(short_id) for i in self.ignored)

    def running_ids(self):
        with self.lock:
            return [c for c, v in self.known.items() if v.get("running")]

    # ---------- evidence ----------
    def emit(self, cid, typ, when, payload, source="docker_api"):
        self.api.ingest(cid, typ, when, source, payload)

    def config_snapshot(self, ci, when, note=None):
        meta = self.meta_from_inspect(ci)
        payload = {k: meta[k] for k in ("name", "image_ref", "status", "privileged", "capabilities", "mounts", "env", "config")}
        payload["image"] = {k: meta["image"].get(k) for k in ("image_id", "name_tag", "repo_digests", "registry", "provenance_note")}
        if note:
            payload["note"] = note
        self.emit(ci["Id"], "CONFIG", when, payload)

    def backfill(self):
        for c in self.docker.containers.list(all=True):
            ci = self.register(c.id)
            if not ci:
                continue
            now = now_iso()
            self.emit(ci["Id"], "LIFECYCLE", now, {"action": "discovered", "status": ci["State"]["Status"],
                      "detail": "found by startup back-fill; events before agent start are NOT available"})
            self.config_snapshot(ci, now, "captured during back-fill")
            self.api.gap(ci["Id"], "LIFECYCLE", "Container existed before monitoring started: earlier lifecycle and process history unavailable")

    def handle(self, ev):
        if ev.get("Type") != "container":
            return
        action = ev.get("Action") or ev.get("status") or ""
        base, _, detail = action.partition(": ")
        if base not in INTERESTING:
            return
        cid = (ev.get("Actor") or {}).get("ID") or ev.get("id")
        attrs = (ev.get("Actor") or {}).get("Attributes") or {}
        when = iso(parse_ts(ev.get("timeNano") or ev.get("time")))
        if base in ("create", "start") and cid not in self.known and cid not in self.ignored:
            self.register(cid, "created" if base == "create" else "running")
        if cid not in self.known:
            return
        payload = {"action": base, "image": attrs.get("image"), "name": attrs.get("name")}
        if base.startswith("exec"):
            payload["exec_command"] = detail
            if "exitCode" in attrs:
                payload["exit_code"] = attrs["exitCode"]
        if base == "kill":
            payload["signal"] = attrs.get("signal")
        if base == "die":
            payload["exit_code"] = attrs.get("exitCode")

        if base == "start":
            ci = self.register(cid, "running")
            self.emit(cid, "LIFECYCLE", when, payload)
            if ci:
                self.config_snapshot(ci, when)
        elif base == "die":
            with self.lock:
                self.known[cid]["running"] = False
            self.emit(cid, "LIFECYCLE", when, payload)      # record the event first: it must never be lost
            try:
                self.register(cid, "exited")
            except Exception as e:
                self.api.gap(cid, "LIFECYCLE", f"Could not refresh container metadata after die: {e}", when)
            if self.artifacts:
                self.artifacts.diff_snapshot(cid, final=True)
        elif base == "destroy":
            self.api.upsert_container({"container_id": cid, "status": "deleted", "deleted_at": when})
            self.emit(cid, "LIFECYCLE", when, payload)   # triggers automatic reconstruction in the backend
            with self.lock:
                self.known.pop(cid, None)
        else:
            if base in ("create", "rename", "restart", "unpause"):
                self.register(cid)
            self.emit(cid, "LIFECYCLE", when, payload)

    def run(self):
        last = None
        while not self._stop.is_set():
            try:
                kw = {"decode": True, "filters": {"type": ["container"]}}
                if last:
                    kw["since"] = last
                for ev in self.docker.events(**kw):
                    last = int(ev.get("time", time.time()))
                    try:
                        self.handle(ev)
                    except Exception:
                        log.exception("failed handling docker event %s", ev.get("Action"))
            except Exception as e:
                log.error("docker event stream lost: %s - reconnecting", e)
                self.api.gap(None, "LIFECYCLE", f"Docker event stream interrupted at {now_iso()}: {e}")
                time.sleep(2)

    def stop(self):
        self._stop.set()
