from __future__ import annotations

import json
import logging
import os
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from . import __version__
from .service import Citadel
from .util import iso_time


LOGGER = logging.getLogger("citadel.fleet")


class FleetRequestError(Exception):
    def __init__(self, status: Optional[int], message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class NodeAgent:
    """Outbound-only edge agent: enroll, heartbeat, upload events, pull center policy."""

    def __init__(self, service: Citadel):
        if service.config.fleet.role != "node":
            raise ValueError("NodeAgent requires fleet.role=node")
        self.service = service
        self.config = service.config
        self.center_url = (self.config.fleet.center_url or "").rstrip("/")
        self.credentials_path = self.config.node_credentials_path
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._credentials: Optional[Dict[str, Any]] = None
        self._last_error: Optional[str] = None
        self._last_state = "starting"
        self._last_logged_failure = 0.0
        self._summary: Dict[str, Any] = {"state": "starting", "center_url": self.center_url}

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="citadel-node-agent", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # the agent must never kill its gateway thread
                self._handle_failure(exc)
            self._stop.wait(self.config.fleet.sync_seconds)

    # -------------------------------------------------------------------- startup
    def _load_credentials(self) -> Optional[Dict[str, Any]]:
        if self._credentials is not None:
            return self._credentials
        if not self.credentials_path.is_file():
            return None
        try:
            loaded = json.loads(self.credentials_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("节点凭据文件损坏：%s" % self.credentials_path) from exc
        if not isinstance(loaded, dict) or not loaded.get("node_id") or not loaded.get("node_token"):
            raise RuntimeError("节点凭据文件缺少 node_id 或 node_token")
        self._credentials = loaded
        return loaded

    def _save_credentials(self, node_id: str, node_token: str) -> Dict[str, Any]:
        record = {
            "center_url": self.center_url,
            "node_id": node_id,
            "node_token": node_token,
            "enrolled_at": iso_time(time.time()),
        }
        temp = self.credentials_path.with_name(self.credentials_path.name + ".tmp")
        temp.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        try:
            temp.chmod(0o600)
        except OSError:
            pass
        os.replace(temp, self.credentials_path)
        self._credentials = record
        return record

    def _enrollment_token(self) -> str:
        if self.config.fleet.enrollment_token_file is not None:
            try:
                token = self.config.fleet.enrollment_token_file.read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise RuntimeError(
                    "无法读取节点入网令牌文件：%s" % self.config.fleet.enrollment_token_file
                ) from exc
            if token:
                return token
        token = self.config.fleet.enrollment_token or ""
        if not token:
            raise RuntimeError("缺少节点入网令牌")
        return token

    def _enroll(self) -> Dict[str, Any]:
        payload = {
            "name": self.config.fleet.name or socket.gethostname()[:64],
            "hostname": socket.gethostname()[:255],
            "version": __version__,
            "mode": self.config.mode,
            "sync_seconds": self.config.fleet.sync_seconds,
            "tags": ["node"],
        }
        result = self._request(
            "POST", "/api/node/enroll", payload, token=self._enrollment_token()
        )
        if not result.get("node_id") or not result.get("node_token"):
            raise FleetRequestError(None, "中心返回的入网响应不完整")
        record = self._save_credentials(str(result["node_id"]), str(result["node_token"]))
        self.service._log(
            "keep",
            "fleet.enrolled",
            "medium",
            "节点已加入中心控制台：%s" % record["node_id"],
            action="fleet.enroll",
            details={"node_id": record["node_id"], "center_url": self.center_url},
            ts=self.service.clock(),
        )
        return record

    def _ensure_credentials(self) -> Dict[str, Any]:
        record = self._load_credentials()
        if record is None:
            record = self._enroll()
        return record

    # ----------------------------------------------------------------------- HTTP
    def _ssl_context(self) -> Optional[ssl.SSLContext]:
        if not self.center_url.startswith("https://"):
            return None
        if not self.config.fleet.verify_tls:
            return ssl._create_unverified_context()
        if self.config.fleet.ca_file is not None:
            return ssl.create_default_context(cafile=str(self.config.fleet.ca_file))
        return ssl.create_default_context()

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        token: Optional[str] = None,
    ) -> Dict[str, Any]:
        url = self.center_url + path
        headers = {
            "Accept": "application/json",
            "User-Agent": "CitadelNode/%s" % __version__,
        }
        data = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token
        request = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(
                request,
                timeout=self.config.fleet.timeout_seconds,
                context=self._ssl_context(),
            ) as response:
                body = response.read(4 * 1024 * 1024)
        except HTTPError as exc:
            raw = exc.read(4096)
            detail = ""
            try:
                parsed = json.loads(raw.decode("utf-8"))
                detail = str(parsed.get("message") or parsed.get("error") or "")
            except Exception:
                detail = raw.decode("utf-8", "replace")[:200]
            raise FleetRequestError(exc.code, detail or ("HTTP %d" % exc.code)) from exc
        except (URLError, OSError, TimeoutError) as exc:
            reason = getattr(exc, "reason", exc)
            raise FleetRequestError(None, str(reason)[:240]) from exc
        try:
            value = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FleetRequestError(None, "中心返回了非 JSON 响应") from exc
        if not isinstance(value, dict):
            raise FleetRequestError(None, "中心返回了意外响应")
        return value

    # ----------------------------------------------------------------------- work
    def tick(self) -> None:
        credentials = self._ensure_credentials()
        node_token = str(credentials["node_token"])
        node_id = str(credentials["node_id"])
        heartbeat = self._request(
            "POST",
            "/api/node/heartbeat",
            {
                "version": __version__,
                "hostname": socket.gethostname()[:255],
                "mode": self.config.mode,
                "heartbeat_seconds": self.config.fleet.sync_seconds,
                "summary": self.service.node_heartbeat_summary(),
            },
            token=node_token,
        )
        remote_revision = int(heartbeat.get("policy_revision") or 0)
        applied_revision = self.service.applied_center_policy_revision()
        if applied_revision is None or applied_revision != remote_revision:
            query = "" if applied_revision is None else "?known_revision=%d" % applied_revision
            snapshot = self._request("GET", "/api/node/policy" + query, token=node_token)
            if snapshot.get("changed", True):
                self.service.apply_center_policy(snapshot)
        self._upload_events(node_token)
        self._mark_success(node_id)

    def _upload_events(self, node_token: str) -> None:
        store = self.service.store
        cursor_raw = store.get_meta("fleet_node_event_cursor", None)
        if cursor_raw is None:
            # Start with events produced after enrollment; do not flood a new center
            # with the node's entire local history.
            cursor = store.latest_event_id()
            store.set_meta("fleet_node_event_cursor", cursor)
        else:
            cursor = int(cursor_raw or 0)
        while True:
            rows = store.events_after(cursor, limit=self.config.fleet.batch_size)
            if not rows:
                break
            payload = {
                "events": [
                    {
                        "node_event_id": int(event["id"]),
                        "ts": float(event["ts"]),
                        "layer": event["layer"],
                        "type": event["type"],
                        "severity": event["severity"],
                        "ip": event.get("ip"),
                        "action": event.get("action") or "",
                        "message": event["message"],
                        "details": event.get("details") or {},
                    }
                    for event in rows
                ]
            }
            self._request("POST", "/api/node/events", payload, token=node_token)
            cursor = int(rows[-1]["id"])
            store.set_meta("fleet_node_event_cursor", cursor)
            if len(rows) < self.config.fleet.batch_size:
                break

    def _mark_success(self, node_id: str) -> None:
        previous = self._last_state
        self._last_state = "connected"
        self._last_error = None
        self.service.update_fleet_status(
            state="connected",
            node_id=node_id,
            last_sync_at=iso_time(self.service.clock()),
            last_error=None,
            policy_revision=self.service.applied_center_policy_revision(),
        )
        if previous != "connected":
            self.service._log(
                "keep",
                "fleet.connected",
                "info",
                "节点已连接中心控制台",
                action="fleet.connected",
                details={"center_url": self.center_url},
                ts=self.service.clock(),
            )

    def _handle_failure(self, exc: Exception) -> None:
        status = getattr(exc, "status", None)
        message = getattr(exc, "message", None) or str(exc) or type(exc).__name__
        state = "unauthorized" if status == 401 else "disconnected"
        self._last_error = str(message)[:240]
        if state != self._last_state or self.service.clock() - self._last_logged_failure >= 300:
            self._last_logged_failure = self.service.clock()
            self.service.update_fleet_status(state=state, last_error=self._last_error)
            self.service._log(
                "keep",
                "fleet.sync_error",
                "medium",
                "节点中心同步失败：%s" % self._last_error,
                action="fleet.error",
                details={"center_url": self.center_url, "status": status},
                ts=self.service.clock(),
            )
        else:
            self.service.update_fleet_status(state=state, last_error=self._last_error)
        self._last_state = state
