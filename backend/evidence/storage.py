"""Evidence storage backends. The evidence lives OUTSIDE the monitored container.

LocalStorage : write-once files (exclusive create + read-only mode). Good for development.
S3Storage    : versioned bucket, optional S3 Object Lock retention (bucket must be created with Object Lock enabled).

Hashing alone does NOT make evidence immutable: it makes tampering *detectable*. Immutability comes from access control,
retention policy, bucket versioning and Object Lock (WORM) - see docs/ARCHITECTURE.md.
"""
import os
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.config import settings


class Storage(ABC):
    @abstractmethod
    def put(self, key: str, data: bytes) -> str: ...

    @abstractmethod
    def get(self, key: str) -> bytes: ...

    @abstractmethod
    def list(self, prefix: str) -> list: ...

    @abstractmethod
    def uri(self, key: str) -> str: ...


class LocalStorage(Storage):
    def __init__(self, root: Path | None = None):
        self.root = Path(root or settings.evidence_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if self.root not in p.parents and p != self.root:
            raise ValueError("path traversal blocked")
        return p

    def put(self, key: str, data: bytes) -> str:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "xb") as f:  # 'x' = fail if exists -> write-once
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(p, 0o444)
        except OSError:
            pass
        return self.uri(key)

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def list(self, prefix: str) -> list:
        base = self._path(prefix) if prefix else self.root
        if not base.exists():
            return []
        return sorted(str(p.relative_to(self.root)).replace(os.sep, "/") for p in base.rglob("*") if p.is_file())

    def uri(self, key: str) -> str:
        return f"file://{self._path(key)}"


class S3Storage(Storage):
    def __init__(self):
        import boto3  # optional dependency (AWS mode only)
        if not settings.s3_bucket:
            raise RuntimeError("S3_BUCKET is not set")
        self.bucket = settings.s3_bucket
        self.prefix = settings.s3_prefix.strip("/")
        self.s3 = boto3.client("s3", region_name=settings.s3_region)

    def _k(self, key: str) -> str:
        return f"{self.prefix}/{key}" if self.prefix else key

    def put(self, key: str, data: bytes) -> str:
        kwargs = dict(Bucket=self.bucket, Key=self._k(key), Body=data, ContentType="application/json")
        if settings.s3_object_lock_mode in ("GOVERNANCE", "COMPLIANCE"):
            kwargs["ObjectLockMode"] = settings.s3_object_lock_mode
            kwargs["ObjectLockRetainUntilDate"] = datetime.now(timezone.utc) + timedelta(days=settings.s3_retention_days)
        self.s3.put_object(**kwargs)
        return self.uri(key)

    def get(self, key: str) -> bytes:
        try:
            return self.s3.get_object(Bucket=self.bucket, Key=self._k(key))["Body"].read()
        except self.s3.exceptions.NoSuchKey as e:
            raise FileNotFoundError(key) from e

    def list(self, prefix: str) -> list:
        out, token = [], None
        full = self._k(prefix)
        while True:
            kw = dict(Bucket=self.bucket, Prefix=full)
            if token:
                kw["ContinuationToken"] = token
            r = self.s3.list_objects_v2(**kw)
            cut = len(self.prefix) + 1 if self.prefix else 0
            out += [o["Key"][cut:] for o in r.get("Contents", [])]
            if not r.get("IsTruncated"):
                return sorted(out)
            token = r["NextContinuationToken"]

    def uri(self, key: str) -> str:
        return f"s3://{self.bucket}/{self._k(key)}"


_storage = None


def get_storage() -> Storage:
    global _storage
    if _storage is None:
        _storage = S3Storage() if settings.storage_backend == "s3" else LocalStorage()
    return _storage
