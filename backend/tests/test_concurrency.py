"""Concurrency regression test for the manifest race seen on 2026-11-19 (case CASE-20261119-0309A75A).

Two ingests arriving together could both be given the same sequence number. S3 overwrites silently, so the loser's
manifest entry replaced the real one while the database (UNIQUE(case_id, seq)) rejected the loser.

The storage here behaves like S3 (overwrite allowed, ~15 ms per write) and every thread uses its OWN EvidenceManager,
the worst case. Clients retry a failed ingest, as the real agent does.
"""
import threading
import time
import uuid

from app.db import init_db, tx
from app.services import containers as svc
from evidence import evidence_manager as em
from evidence.integrity import verify_case
from evidence.storage import Storage


class SlowS3LikeStorage(Storage):
    def __init__(self, delay=0.015):
        self.d, self.delay, self.lock = {}, delay, threading.Lock()

    def put(self, key, data):
        time.sleep(self.delay)
        with self.lock:
            self.d[key] = data          # overwrite allowed, like S3 without conditional writes
        return self.uri(key)

    def get(self, key):
        try:
            return self.d[key]
        except KeyError:
            raise FileNotFoundError(key)

    def list(self, prefix):
        return sorted(k for k in self.d if k.startswith(prefix))

    def uri(self, key):
        return "mem://" + key


def _case():
    init_db()
    cid = uuid.uuid4().hex + uuid.uuid4().hex
    r = svc.upsert_container({"container_id": cid, "name": "victim", "status": "running",
                              "created_at": "2026-11-18T10:00:00Z", "privileged": False,
                              "image": {"image_id": "sha256:" + "a" * 64, "name_tag": "x:latest", "repo_digests": []}})
    return r["case_id"], cid


def _run(n_threads, per_thread, shared_manager):
    case_id, cid = _case()
    storage = SlowS3LikeStorage()
    mgrs = [em.EvidenceManager(storage=storage)] * n_threads if shared_manager else \
           [em.EvidenceManager(storage=storage) for _ in range(n_threads)]
    errors, start = [], threading.Barrier(n_threads)

    def worker(i):
        start.wait()
        for j in range(per_thread):
            for attempt in range(8):                       # the agent retries a failed ingest
                try:
                    mgrs[i].ingest(cid, "PROCESS", "2026-11-18T10:00:%02d.000000Z" % (j % 60), "falco",
                                   {"pid": i * 1000 + j, "ppid": 1, "name": "sh", "exe": "/bin/sh", "cmdline": f"sh -c {i}-{j}", "uid": 0})
                    break
                except Exception as e:
                    last = e
                    time.sleep(0.01)
            else:
                errors.append(repr(last))

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return case_id, storage, errors


def _check(case_id, storage, errors, expected):
    assert not errors, errors[:3]
    with tx() as c:
        seqs = [r["seq"] for r in c.execute("SELECT seq FROM evidence WHERE case_id=? ORDER BY seq", (case_id,))]
    assert seqs == list(range(1, expected + 1)), "database sequence numbers must be unique and gap-free"
    mf = storage.list(f"{case_id}/_manifest/")
    assert len(mf) == expected, "exactly one manifest entry per record (no stray entries)"
    res = verify_case(case_id, storage=storage)
    assert res["result"] == "PASS", res["problems"][:3]
    assert res["counts"]["VERIFIED"] == expected


def test_parallel_ingest_separate_managers():
    case_id, storage, errors = _run(n_threads=8, per_thread=5, shared_manager=False)
    _check(case_id, storage, errors, 40)


def test_parallel_ingest_get_manager_singleton():
    em._manager = None
    seen = []
    ts = [threading.Thread(target=lambda: seen.append(id(em.get_manager()))) for _ in range(100)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(set(seen)) == 1, "get_manager() must create exactly one manager"
