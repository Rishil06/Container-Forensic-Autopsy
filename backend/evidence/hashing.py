"""SHA-256 helpers and the hash chain.

Chain rule (per case):  chain_hash(n) = SHA256( prev_chain_hash | sha256(record) | evidence_id | event_time | seq )
Changing, removing or re-ordering any record breaks every later chain_hash.
"""
import hashlib
import json

GENESIS = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def chain_hash(prev: str, sha256: str, evidence_id: str, event_time: str, seq: int) -> str:
    return sha256_bytes(f"{prev}|{sha256}|{evidence_id}|{event_time}|{seq}".encode("utf-8"))
