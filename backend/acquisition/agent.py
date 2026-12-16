"""Acquisition agent entrypoint:  python -m acquisition.agent
Run it BEFORE starting containers you want to investigate."""
import logging
import signal
import sys
import threading
import time

from app.config import settings
from acquisition.artifact_collector import ArtifactCollector
from acquisition.client import ApiClient
from acquisition.docker_monitor import DockerMonitor
from acquisition.falco_collector import FalcoCollector


def main():
    settings.runtime_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler(settings.runtime_dir / "agent.log")])
    log = logging.getLogger("agent")
    api = ApiClient()
    if not api.wait_until_up():
        log.error("Evidence API %s is not reachable. Start it first (scripts/start_backend.sh).", settings.api_url)
        sys.exit(1)
    monitor = DockerMonitor(api)
    artifacts = ArtifactCollector(api, monitor)
    monitor.artifacts = artifacts
    falco = FalcoCollector(api, monitor, artifacts)
    monitor.backfill()
    artifacts.start()
    falco.start()
    threading.Thread(target=monitor.run, daemon=True, name="docker-events").start()
    log.info("Agent running. Docker events + Falco tail active. Ctrl+C to stop.")
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    tick = 0
    while not stop.is_set():
        time.sleep(2)
        tick += 1
        api.flush_spool()
        if tick % 15 == 0:
            log.info("falco counters: %s", falco.counters)
    for t in (falco, artifacts, monitor):
        t.stop()
    log.info("Agent stopped.")


if __name__ == "__main__":
    main()
