# Container Forensic Autopsy

**Real-time evidence acquisition, preservation and post-deletion attack reconstruction for Docker containers.**

Container Forensic Autopsy is a forensic investigation platform designed to address the loss of evidence in ephemeral container environments. It collects runtime activity while containers are alive, preserves evidence independently of Docker, and reconstructs suspicious activity even after a monitored container has been removed.

## Problem statement

Containers can be stopped, replaced or deleted within seconds. Investigating a compromised container after deletion is difficult because its filesystem, process information and runtime metadata may no longer be available. This project takes a proactive approach: collect before deletion, preserve independently, and investigate afterwards.

The platform is intended for controlled security labs, forensic research and demonstrations of container incident investigation. It is not a production-ready EDR or a tool for recovering activity that was never captured.

## Features

- **Runtime monitoring:** Docker lifecycle events, container metadata, process execution, network connections and selected file activity using Docker APIs and Falco.
- **Evidence acquisition:** Collect available file artifacts, filesystem changes and runtime metadata; record collection failures as forensic gaps.
- **Evidence preservation:** Redact recognized secrets, calculate SHA-256 hashes and maintain a chained evidence manifest in local storage or AWS S3.
- **Integrity verification:** Identify verified, tampered and missing evidence records.
- **Attack reconstruction:** Correlate preserved events into timelines, process lineage and observed or inferred findings without requiring the original container.
- **Investigation dashboard:** Search containers, inspect evidence, view timelines and lineage, and generate PDF forensic reports.
- **Reproducible lab:** An isolated Docker simulation generates synthetic suspicious activity and deletes the victim container to demonstrate post-deletion investigation.

## Architecture

```mermaid
flowchart TD
    D[Docker Engine] --> A[Acquisition agent]
    C[Container runtime activity] --> F[Falco / eBPF]
    F --> A
    A -->|Authenticated ingestion| E[FastAPI evidence pipeline]
    E --> S[(Local evidence or AWS S3)]
    E --> M[(SQLite metadata)]
    S --> R[Reconstruction engine]
    M --> R
    R --> U[React investigation dashboard]
    R --> P[PDF forensic report]
```

Docker provides lifecycle events and metadata, while Falco observes runtime system calls. The acquisition agent forwards records to the backend through `POST /internal/ingest` using a shared `X-Ingest-Token`. The evidence pipeline redacts, hashes and stores records alongside an independent manifest. The reconstruction engine reads preserved evidence and database metadata rather than querying the deleted container.

See [architecture and acquisition details](docs/ARCHITECTURE.md).

## Technology stack

| Layer | Technology |
| --- | --- |
| Backend and acquisition | Python, FastAPI, Docker Engine API |
| Runtime monitoring | Falco, modern eBPF |
| Frontend | React, Vite, Tailwind CSS |
| Metadata | SQLite |
| Evidence storage | Local filesystem or AWS S3, optional Object Lock |
| Integrity | SHA-256, chained manifest |
| Testing | pytest, isolated Docker simulation |

## Installation and local demonstration

### 1. Requirements

Use Ubuntu 22.04 or 24.04 on a dedicated Linux host, VM or EC2 instance. A VM with 4 GB RAM, 2 CPUs and 30 GB disk is a suggested starting configuration. The Linux kernel must be at least 5.8 with BTF support (`/sys/kernel/btf/vmlinux`). Docker Desktop on Windows/macOS is not the supported runtime; use an Ubuntu VM instead.

Falco and the acquisition components require elevated access to the host or Docker. Review the scripts before executing them and use only a lab you control. The dashboard API has no user authentication; keep it bound to localhost.

### 2. Clone and install dependencies

```bash
git clone https://github.com/Rishil06/Container-Forensic-Autopsy.git
cd Container-Forensic-Autopsy
bash scripts/setup_ubuntu.sh
```

The setup script installs Docker, Docker Compose, Python tooling and Node.js 20. Log out and back in after setup so Docker group membership takes effect. Docker group membership grants powerful host access.

From the repository root:

```bash
bash scripts/check_env.sh
cp -n .env.example .env
nano .env
```

Set `INGEST_TOKEN` to a new random secret (for example, generate one with `python3 -c 'import secrets; print(secrets.token_hex(32))'`). Keep `.env` private. For the first run, retain `STORAGE_BACKEND=local` and `MONITOR_MODE=all` on the dedicated lab host.

| Setting | Purpose |
| --- | --- |
| `INGEST_TOKEN` | Shared secret for agent-to-API ingestion |
| `API_URL` | Backend URL (default `http://127.0.0.1:8000`) |
| `STORAGE_BACKEND` | `local` or `s3` |
| `MONITOR_MODE` | `all` or `labeled` |
| `SNAPSHOT_INTERVAL` | Snapshot interval in seconds |

### 3. Synchronize the host clock and build the dashboard

Accurate timestamps are essential for correlating forensic events.

```bash
sudo timedatectl set-ntp true
timedatectl show -p NTPSynchronized --value
```

Wait until the result is `yes`. Then build the frontend:

```bash
cd frontend
npm ci
npm run build
cd ..
```

### 4. Start the platform

```bash
bash scripts/start_all.sh
```

This checks clock synchronization and starts Falco, the backend and the acquisition agent. Inspect startup messages and logs before proceeding:

```bash
docker logs --tail 30 forensic-falco
tail -n 30 runtime/backend.log runtime/agent.log
```

Open the dashboard at **http://127.0.0.1:8000** on the Ubuntu host. FastAPI documentation is available at http://127.0.0.1:8000/docs.

Start monitoring before creating the containers you intend to investigate.

### 5. Reproduce the forensic investigation

From the repository root, run the supplied simulation in the isolated lab:

```bash
bash simulations/run_attack.sh
```

The script creates the lab containers, generates controlled suspicious activity using synthetic data, stops and removes the victim container, confirms its deletion, and requests reconstruction and integrity verification using preserved evidence. No real credentials or external targets are required.

Copy the printed container ID or case ID and open **Investigate a container** in the dashboard. Explore the attack timeline, lineage, evidence verification and PDF report. The key demonstration is that the investigation remains available even though Docker no longer has the victim container.

## Optional AWS S3 storage

The local demonstration requires no AWS account. For cloud-backed preservation, the project supports S3 evidence storage, versioning and Object Lock. The backend, dashboard, acquisition agent and SQLite index remain on the Linux host.

Follow [AWS setup instructions](docs/AWS.md) to create a private bucket, configure least-privilege collector permissions and set up credentials through an instance role or AWS credentials file. Configure `.env` with your own bucket and region:

```dotenv
STORAGE_BACKEND=s3
S3_BUCKET=YOUR-EVIDENCE-BUCKET
S3_PREFIX=forensic-evidence
AWS_REGION=ap-south-1
S3_OBJECT_LOCK_MODE=GOVERNANCE
S3_RETENTION_DAYS=1
```

Restart the platform after changing configuration. Governance retention can be bypassed by authorized administrators; Compliance retention cannot be bypassed before expiry. Use short retention for lab testing, consider AWS charges and never commit credentials. Switching storage backends makes earlier cases unavailable under the new backend.

## Testing and validation

The project includes automated tests for evidence hashing, missing or modified records, concurrent ingestion, Falco event parsing, reconstruction, API behavior and report generation. Run them after the backend has created its virtual environment:

```bash
cd backend
source ../.venv/bin/activate
python -m pytest -q tests
cd ..
```

Tests use local storage and synthetic events; they do not establish live Falco capture. Use the isolated simulation for that end-to-end validation. The development notes document fixes for clock skew, concurrent manifest writes, missing lifecycle events and integrity verification edge cases. AWS testing and retention behavior are documented separately.

- [Testing findings](docs/TESTING_FINDINGS.md)
- [AWS validation and configuration](docs/AWS.md)

## Repository structure

```text
backend/
  acquisition/       Docker monitoring, Falco collection, artifact acquisition
  app/               FastAPI, configuration and database
  evidence/          Redaction, hashing, storage and integrity verification
  reconstruction/    Correlation, timelines, lineage and findings
  reports/           PDF generation
  tests/             Automated tests
frontend/            React investigation dashboard
falco/rules/         Runtime monitoring rules
scripts/             Setup, startup, environment checks and shutdown
simulations/         Isolated lab and demonstration script
docs/                Architecture, AWS, testing and limitations
```

## Troubleshooting

| Issue | Check |
| --- | --- |
| Docker permission denied | Log out and back in after setup; check Docker group membership. |
| Falco driver errors | Check kernel version, BTF availability and `docker logs forensic-falco`. |
| Clock not synchronized | Enable NTP and wait for synchronization before starting. |
| Backend or agent fails | Inspect `runtime/backend.log` and `runtime/agent.log`. |
| Ingestion returns 401 | Ensure the backend and agent use the same `INGEST_TOKEN`. |
| Missing container activity | Start monitoring before creating the target container; inspect Falco logs and recorded gaps. |

To stop the platform without deleting preserved evidence:

```bash
bash scripts/stop_all.sh
docker compose stop falco
```

## Limitations and security considerations

- Activity before monitoring begins or during downtime cannot be reconstructed unless already captured.
- File collection may race with deletion; gaps are recorded rather than silently ignored.
- Hashes detect integrity failures but do not themselves prevent modification. Storage access controls and retention are separate protections.
- Inferred findings require analyst confirmation. Clock accuracy and PID reuse can affect correlation.
- The dashboard API is intended for local lab access, not public exposure.
- CloudTrail, VPC Flow Logs, Lambda and ECR integration are not implemented.

See [forensic limitations](docs/LIMITATIONS.md) for additional details.

## Author

**Rishil Shah** — M.Sc. Digital Forensics and Information Security

[GitHub profile](https://github.com/Rishil06)
