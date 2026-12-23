from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, Optional

from .service import Citadel


LOGGER = logging.getLogger("citadel.scheduler")


class Scheduler:
    """Small cooperative scheduler for feed updates, integrity and housekeeping."""

    def __init__(self, service: Citadel, clock: Callable[[], float] = time.time):
        self.service = service
        self.clock = clock
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        now = clock()
        self.next_run: Dict[str, float] = {
            "feed": now + service.config.feeds.sync_seconds,
            "integrity": now + service.config.integrity.interval_seconds,
            "enforcement": now + 15,
            "beacon": now + 3,
            "retention": now + 3600,
        }
        self.last_results: Dict[str, Any] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="citadel-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.wait(0.5):
            self.tick()

    def tick(self, now: Optional[float] = None) -> None:
        stamp = self.clock() if now is None else now
        config = self.service.config
        if config.feeds.enabled and stamp >= self.next_run["feed"]:
            self.next_run["feed"] = stamp + config.feeds.sync_seconds
            self._run("feed", lambda: self.service.sync_feed(trigger="schedule"))
        if config.integrity.enabled and stamp >= self.next_run["integrity"]:
            self.next_run["integrity"] = stamp + config.integrity.interval_seconds
            self._run("integrity", self.service.run_integrity_check)
        if stamp >= self.next_run["enforcement"]:
            self.next_run["enforcement"] = stamp + 15
            self._run("enforcement", self.service.sync_enforcement)
        if config.beacon.webhook_url and stamp >= self.next_run["beacon"]:
            self.next_run["beacon"] = stamp + 3
            self._run("beacon", self.service.poll_beacon)
        if stamp >= self.next_run["retention"]:
            self.next_run["retention"] = stamp + 3600
            self._run("retention", self.service.purge_old)

    def _run(self, name: str, func: Callable[[], Any]) -> None:
        try:
            self.last_results[name] = func()
        except Exception as exc:
            LOGGER.exception("scheduled task %s failed", name)
            self.service._log(
                "beacon" if name == "beacon" else "keep",
                "system.task_failed",
                "high",
                "后台任务失败：%s" % name,
                action="error",
                details={"task": name, "error": str(exc)[:200]},
            )
