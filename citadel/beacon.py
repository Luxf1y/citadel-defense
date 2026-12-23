from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from .config import BeaconConfig
from .store import Store
from .util import SEVERITY_ORDER, iso_time


class BeaconNotifier:
    """The beacon tower: batched, cooldown-limited alert delivery to a webhook."""

    def __init__(self, config: BeaconConfig, store: Store, clock: Callable[[], float] = time.time):
        self.config = config
        self.store = store
        self.clock = clock

    def poll_once(self) -> Dict[str, Any]:
        if not self.config.webhook_url:
            return {"enabled": False, "sent": 0, "pending": 0}
        stamp = self.clock()
        last_id = int(self.store.get_meta("beacon_last_event_id", 0) or 0)
        events = self.store.events_after(last_id, limit=200)
        if not events:
            return {"enabled": True, "sent": 0, "pending": 0}
        min_rank = SEVERITY_ORDER.get(self.config.min_severity, 3)
        pending = [
            event for event in events if SEVERITY_ORDER.get(event["severity"], 0) >= min_rank
        ]
        if not pending:
            self.store.set_meta("beacon_last_event_id", events[-1]["id"])
            return {"enabled": True, "sent": 0, "pending": 0}
        last_sent = float(self.store.get_meta("beacon_last_sent_at", 0) or 0)
        if stamp - last_sent < self.config.cooldown_seconds:
            return {"enabled": True, "sent": 0, "pending": len(pending), "cooldown": True}
        payload = {
            "source": "citadel",
            "generated_at": iso_time(stamp),
            "events": pending[-20:],
        }
        request = urllib.request.Request(
            self.config.webhook_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "Citadel/0.1 beacon"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                status = response.status
                if not 200 <= status < 300:
                    raise OSError("unexpected webhook status %s" % status)
        except (OSError, urllib.error.URLError, ValueError) as exc:
            self.store.add_event(
                layer="beacon",
                type="beacon.failed",
                severity="low",
                message="烽火台 Webhook 投递失败",
                action="alert",
                details={"error": str(exc)[:200], "pending": len(pending)},
                ts=stamp,
            )
            return {"enabled": True, "sent": 0, "pending": len(pending), "error": str(exc)[:200]}
        # only advance after a successful delivery, so a transient failure retries later.
        self.store.set_meta("beacon_last_event_id", events[-1]["id"])
        self.store.set_meta("beacon_last_sent_at", stamp)
        return {"enabled": True, "sent": len(pending[-20:]), "pending": 0}
