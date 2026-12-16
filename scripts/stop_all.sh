#!/usr/bin/env bash
# Stops the backend and the agent (Falco is left running; use: docker compose stop falco)
cd "$(dirname "$0")/.."
pkill -f "uvicorn app.main:app" && echo "backend stopped" || echo "backend was not running"
pkill -f "acquisition.agent"   && echo "agent stopped"   || echo "agent was not running"
rm -f runtime/backend.pid runtime/agent.pid
