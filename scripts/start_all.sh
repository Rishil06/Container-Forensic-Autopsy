#!/usr/bin/env bash
# Starts Falco, the backend and the agent in the background.
# Logs: runtime/backend.log and runtime/agent.log. Stop with scripts/stop_all.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p runtime

echo "[0/3] Clock check..."
synced() { [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = "yes" ]; }
for i in $(seq 1 45); do synced && break; sleep 2; done
if ! synced; then
  echo "   CLOCK NOT SYNCHRONIZED - refusing to start (evidence timestamps would be wrong)."
  echo "   Fix:  sudo timedatectl set-ntp true ; sudo systemctl enable --now systemd-timesyncd"
  echo "   Then wait ~20 s, check 'timedatectl | grep synchronized' says yes, and run this script again."
  exit 1
fi
echo "   clock synchronized: $(date -u '+%Y-%m-%d %H:%M:%S') UTC"

echo "[1/3] Falco (always recreated, so it starts from the correct clock)..."
mkdir -p runtime/falco
docker compose up -d --force-recreate falco >/dev/null 2>&1 || echo "   (Falco did not start cleanly - check: docker logs forensic-falco)"
sleep 5

echo "[2/3] Backend..."
if pgrep -f "uvicorn app.main:app" >/dev/null; then
  echo "   already running"
else
  nohup bash scripts/start_backend.sh > runtime/backend.log 2>&1 &
  echo $! > runtime/backend.pid
fi
for i in $(seq 1 30); do
  curl -s -o /dev/null http://127.0.0.1:8000/ && break
  sleep 1
done
curl -s -o /dev/null http://127.0.0.1:8000/ && echo "   backend is up" || echo "   backend NOT responding - see runtime/backend.log"

echo "[3/3] Agent..."
if pgrep -f "acquisition.agent" >/dev/null; then
  echo "   already running"
else
  nohup bash scripts/start_agent.sh > runtime/agent.log 2>&1 &
  echo $! > runtime/agent.pid
fi
sleep 2
pgrep -f "acquisition.agent" >/dev/null && echo "   agent is running" || echo "   agent NOT running - see runtime/agent.log"

echo
echo "Dashboard: http://127.0.0.1:8000"
echo "Storage:   $(grep -E '^STORAGE_BACKEND=' .env 2>/dev/null || echo 'STORAGE_BACKEND not set in .env (default)')"
echo "Logs:      tail -f runtime/backend.log runtime/agent.log"
