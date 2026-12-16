"""HTTP client from the acquisition agent to the evidence pipeline. Failed sends are spooled to disk and retried,
so a temporary API outage does not silently lose evidence."""
import base64
import json
import logging
import time
import uuid

import requests

from app.config import settings

log = logging.getLogger("agent.client")


class ApiClient:
    def __init__(self):
        self.s = requests.Session()
        self.s.headers["X-Ingest-Token"] = settings.ingest_token
        self.base = settings.api_url.rstrip("/")
        self.spool = settings.runtime_dir / "spool"
        self.spool.mkdir(parents=True, exist_ok=True)

    def wait_until_up(self, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.s.get(f"{self.base}/api/health", timeout=3).ok:
                    return True
            except requests.RequestException:
                pass
            time.sleep(1)
        return False

    def _post(self, path, body, retries=3):
        err = None
        for i in range(retries):
            try:
                r = self.s.post(f"{self.base}{path}", json=body, timeout=15)
                if r.status_code < 500:
                    return r
                err = f"HTTP {r.status_code}"
            except requests.RequestException as e:
                err = str(e)
            time.sleep(0.5 * (2 ** i))
        self._spool(path, body)
        log.error("API unreachable (%s); spooled %s", err, path)
        return None

    def _spool(self, path, body):
        (self.spool / f"{time.time_ns()}-{uuid.uuid4().hex[:6]}.json").write_text(json.dumps({"path": path, "body": body}))

    def flush_spool(self):
        for f in sorted(self.spool.glob("*.json")):
            try:
                item = json.loads(f.read_text())
                r = self.s.post(f"{self.base}{item['path']}", json=item["body"], timeout=15)
            except (requests.RequestException, ValueError):
                return
            if r.status_code >= 500:
                return
            if r.status_code >= 400:
                log.error("dropping spooled item %s: HTTP %s %s", f.name, r.status_code, r.text[:200])
            f.unlink()

    def upsert_container(self, meta):
        r = self._post("/internal/containers", meta)
        return r.json() if r is not None and r.ok else None

    def resolve(self, prefix):
        try:
            r = self.s.get(f"{self.base}/internal/resolve/{prefix}", timeout=5)
            return r.json()["container_id"] if r.ok else None
        except requests.RequestException:
            return None

    def ingest(self, container_id, artifact_type, event_time, source, payload, attachment: bytes | None = None):
        body = {"container_id": container_id, "artifact_type": artifact_type, "event_time": event_time,
                "source": source, "payload": payload}
        if attachment is not None:
            body["attachment_b64"] = base64.b64encode(attachment).decode()
        r = self._post("/internal/ingest", body)
        if r is not None and not r.ok:
            log.error("ingest rejected: HTTP %s %s", r.status_code, r.text[:200])
        return r

    def gap(self, container_id, artifact_type, reason, occurred_at=None):
        return self._post("/internal/gaps", {"container_id": container_id, "artifact_type": artifact_type,
                                             "reason": reason, "occurred_at": occurred_at})
