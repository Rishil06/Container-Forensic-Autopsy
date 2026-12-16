#!/usr/bin/env bash
# One-time setup on Ubuntu 22.04 / 24.04. Review before running (uses sudo).
set -euo pipefail
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 python3 python3-venv python3-pip curl ca-certificates git
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
cp -n .env.example .env || true
echo "Kernel: $(uname -r)  (need >= 5.8 for Falco modern eBPF)"
echo "IMPORTANT: log out and log in again so the 'docker' group applies, then continue with the README."
