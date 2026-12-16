#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p runtime/falco
docker compose up -d falco
sleep 5
echo "--- falco logs (look for 'Loaded event sources' / 'modern ebpf' and NO errors) ---"
docker logs --tail 25 forensic-falco
echo "Events file: runtime/falco/events.json  (appears after the first event)"
