# Container Forensic Autopsy
Real-time evidence acquisition and post-deletion attack reconstruction for ephemeral Docker containers.
**Capture before deletion, preserve evidence, reconstruct after deletion.**

## 1. Which OS to use
**Native Linux: Ubuntu 22.04 or 24.04** (VM, dual-boot or EC2), kernel **>= 5.8** (`uname -r`) with BTF (`/sys/kernel/btf/vmlinux` exists).
Do **not** use Windows/macOS Docker Desktop: Falco cannot reliably see syscalls inside its hidden VM.
On Windows/macOS: install Ubuntu 22.04/24.04 in VirtualBox/VMware (4 GB RAM, 2 CPUs, 30 GB disk) and work inside it.

## 2. One-time setup (Ubuntu)
```bash
cd container-forensic-autopsy
./scripts/setup_ubuntu.sh          # installs docker, python venv tools, node 20. Then LOG OUT and LOG IN.
./scripts/check_env.sh             # every line should say [ok]
cp -n .env.example .env            # change INGEST_TOKEN to any random string
```
Configuration (all in `.env`): `INGEST_TOKEN` (shared secret agent<->API), `STORAGE_BACKEND` (`local` default, `s3` for AWS),
`MONITOR_MODE` (`all` or `labeled`), `SNAPSHOT_INTERVAL`. Nothing else is needed for the local demo.

## 3. Run it (4 terminals, in this order)
```bash
# 1. Falco sensor (privileged container, eBPF)
./scripts/start_falco.sh            # logs must show no errors; runtime/falco/events.json appears after the first event

# 2. Backend API + evidence pipeline (creates .venv on first run)
./scripts/start_backend.sh          # http://127.0.0.1:8000  (API docs at /docs)

# 3. Acquisition agent. START IT BEFORE THE CONTAINERS you want to investigate.
./scripts/start_agent.sh

# 4. Dashboard
cd frontend && npm install && npm run build      # then open http://127.0.0.1:8000 (single port)
#    or development mode:  npm run dev  ->  http://localhost:5173
```

## 4. Demo (the success test)
```bash
./simulations/run_attack.sh
```
Builds the isolated lab (`internal: true` network, synthetic data), runs 7 harmless attack steps in the victim container, **stops and deletes it**,
confirms Docker no longer knows it, then reconstructs from preserved evidence and verifies hashes.
In the dashboard enter the printed container ID in **Investigate a container**, then use Attack timeline, Lineage, Evidence (Verify) and Reports (PDF).
Scenario details: `simulations/SCENARIOS.md`.

Tamper demo: `chmod u+w` a file under `evidence/<case>/...`, change a byte, press **Verify integrity**: that record turns *Tampered*.

## 5. Tests
```bash
cd backend && source ../.venv/bin/activate && python -m pytest -q tests     # 10 tests
```
They use synthetic events to check hashing, hash chain, tamper/missing detection, reconstruction after deletion, API, PDF and Falco JSON parsing.
They do **not** prove live Falco capture; `run_attack.sh` does.

## 6. Layout
```
backend/app            FastAPI: api/public.py (dashboard), api/internal.py (agent contract), db.py, services/
backend/acquisition    docker_monitor, falco_collector, artifact_collector, agent, client          (Person 1)
backend/evidence       evidence_manager, hashing, redaction, storage, integrity                    (Person 2)
backend/reconstruction rules, correlation, timeline, lineage, engine; backend/reports/pdf_report   (Person 3)
frontend/              React + Tailwind dashboard                                                  (Person 3)
falco/rules            forensic_rules.yaml        simulations/  lab, run_attack.sh, SCENARIOS.md
docs/                  ARCHITECTURE.md  AWS.md  LIMITATIONS.md
```
Interface between modules: `POST /internal/ingest {container_id, artifact_type, event_time, source, payload, attachment_b64?}` with header `X-Ingest-Token`.

## 7. Troubleshooting
| Symptom | Fix |
|---|---|
| `docker: permission denied` | `sudo usermod -aG docker $USER`, log out and in |
| Falco exits / driver errors | `docker logs forensic-falco`. Needs kernel >= 5.8 + BTF. Try pinning a tag (e.g. `falcosecurity/falco:0.39.2`) in docker-compose.yml |
| No events file | run any command in a container; the agent waits for `runtime/falco/events.json` |
| Agent: "Evidence API not reachable" | start the backend first; check `API_URL` |
| 401 on ingest | `INGEST_TOKEN` differs: use the same `.env` everywhere |
| Events missing for a container | agent started after it: restart agent, recreate container |
