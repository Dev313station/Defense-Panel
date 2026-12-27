"""Collector daemon entrypoint: python -m app.collectors"""
from __future__ import annotations

import logging
import signal
import sys
import time

from .. import config, db, posture
from . import runs

log = logging.getLogger("collector")


def _setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO, stream=sys.stdout,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


class Collector:
    def __init__(self) -> None:
        self._next = {"tail": 0.0, "osquery": 0.0, "crowdsec": 0.0, "posture": 0.0, "prune": 0.0}
        self._stop = False

    def stop(self, *_a) -> None:
        self._stop = True

    def _due(self, name: str, interval: float, now: float) -> bool:
        if now >= self._next[name]:
            self._next[name] = now + interval
            return True
        return False

    def run_once(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        if self._due("tail", config.TAIL_INTERVAL, now):
            n = runs.run_tails()
            if any(v > 0 for v in n.values()):
                log.info("tails: %s", {k: v for k, v in n.items() if v > 0})
        if self._due("osquery", config.OSQUERY_INTERVAL, now):
            n = runs.run_osquery()
            if n:
                log.info("osquery: %d new egress events", n)
        if self._due("crowdsec", config.CROWDSEC_INTERVAL, now):
            n = runs.run_crowdsec()
            if n:
                log.info("crowdsec: %d new decisions", n)
        if self._due("posture", config.POSTURE_INTERVAL, now):
            runs.run_aide()
            p = posture.refresh()
            log.info("posture: score=%.1f summary=%s", p["score"], p["summary"])
        if self._due("prune", config.PRUNE_INTERVAL, now):
            removed = db.prune()
            if removed:
                log.info("prune: removed %d old events", removed)

    def loop(self) -> None:
        log.info("collector starting (log_dir=%s state=%s)", config.LOG_DIR, config.STATE_DIR)
        while not self._stop:
            try:
                self.run_once()
            except Exception:  # noqa: BLE001
                log.exception("collector tick failed")
            time.sleep(min(0.5, config.TAIL_INTERVAL))


def main() -> int:
    _setup_logging()
    db.init_db()
    c = Collector()
    signal.signal(signal.SIGTERM, c.stop)
    signal.signal(signal.SIGINT, c.stop)
    c.loop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
