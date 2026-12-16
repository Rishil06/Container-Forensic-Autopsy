# Architecture

```mermaid
flowchart LR
  V[Victim container] -.syscalls.-> K[(Kernel)] --> F[Falco: FORENSIC rules, JSON file]
  D[Docker Engine API] --> DM[docker_monitor]
  F --> FC[falco_collector] --> AC[artifact_collector: copy + hash files, docker diff]
  DM & FC & AC -->|POST /internal/ingest| EM[evidence_manager: redact, classify, hash, chain]
  EM --> ST[(Evidence store: local files or S3 + Object Lock)]
  EM --> DB[(SQLite metadata)]
  ST & DB --> RE[Reconstruction engine - no Docker access]
  RE --> API[FastAPI] --> UI[React dashboard]
  API --> PDF[PDF report]
```

## Acquisition matrix
| Artifact | Source | Limitation |
|---|---|---|
| Lifecycle (create/start/die/stop/destroy/exec) | Docker events | only while the agent runs; back-fill flags earlier history as a gap |
| Image/container metadata, env (redacted), mounts, caps, privileged | Docker inspect | no digest for locally built images: shown as unavailable |
| Process execution | **Falco** execve | cmdline may be truncated |
| Network connect/accept | **Falco** | DNS only as connections to port 53 |
| File write/create/delete/rename, sensitive reads | **Falco** | failed opens give no fd; the command line is still captured |
| File content + SHA-256 | artifact_collector (`get_archive`) | race with deletion: recorded as GAP |
| Filesystem diff | Docker diff | no per-change timestamps |
| CloudTrail / VPC Flow Logs | AWS (docs/AWS.md) | control plane / metadata only, minutes of delay |

## Evidence integrity
1. Secrets are redacted before hashing and storage.
2. Each record is canonical JSON stored write-once at `<case>/<container>/<type>/<id>.json`.
3. Each record has a manifest entry `<case>/_manifest/<seq>.json` in the evidence store (independent of the DB) with `chain_hash = SHA256(prev | sha256 | id | time | seq)`.
4. Verification re-hashes every object, compares with manifest and DB, checks the chain and the head. Statuses: Verified, Tampered, Missing.
5. Hashing makes tampering detectable, not impossible. Immutability needs access control, retention, versioning and S3 Object Lock.
6. Collection failures are stored as GAP evidence and `forensic_gaps` rows, never skipped silently.

## Reconstruction
Reads only DB metadata and the evidence store. Findings are OBSERVED (in evidence) or INFERRED (analytical). Missing evidence is listed.
Process attribution uses (pid, nearest preceding exec); PID reuse is a known ambiguity.
