from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from citadel.service import Citadel
from tests.helpers import FakeClock, make_config


class HookHandler(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        HookHandler.received.append(body)
        self.send_response(204)
        self.end_headers()

    def log_message(self, fmt, *args):
        return


def test_beacon_is_disabled_without_webhook(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        result = service.poll_beacon()
        assert result == {"enabled": False, "sent": 0, "pending": 0}
        assert service.store.get_meta("beacon_last_event_id") is None
    finally:
        service.close()


def test_beacon_pushes_high_events_with_cooldown(tmp_path) -> None:
    HookHandler.received = []
    server = HTTPServer(("127.0.0.1", 0), HookHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    config = make_config(tmp_path)
    config.beacon.webhook_url = "http://127.0.0.1:%d/hook" % server.server_address[1]
    config.beacon.min_severity = "high"
    config.beacon.cooldown_seconds = 60
    clock = FakeClock()
    service = Citadel(config, clock=clock)
    try:
        service.store.add_event("keep", "test.info", "low", "not eligible", ts=clock())
        service.store.add_event("outer_wall", "request.blocked", "high", "first", ip="203.0.113.5", ts=clock())
        service.store.add_event("outer_wall", "request.blocked", "high", "second", ip="203.0.113.5", ts=clock())
        result = service.poll_beacon()
        assert result == {"enabled": True, "sent": 2, "pending": 0}
        assert len(HookHandler.received) == 1
        payload = HookHandler.received[0]
        assert payload["source"] == "citadel"
        assert [event["message"] for event in payload["events"]] == ["first", "second"]
        assert payload["events"][0]["details"] == {}

        service.store.add_event("outer_wall", "request.blocked", "critical", "third", ip="203.0.113.6", ts=clock())
        cooling = service.poll_beacon()
        assert cooling["cooldown"] is True
        assert cooling["sent"] == 0
        assert len(HookHandler.received) == 1

        clock.advance(61)
        after = service.poll_beacon()
        assert after["sent"] == 1
        assert len(HookHandler.received) == 2
        assert HookHandler.received[1]["events"][0]["message"] == "third"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        service.close()
