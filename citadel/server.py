from __future__ import annotations

import logging
import signal
import threading
from typing import Any, Dict, Optional

from . import __version__
from .control import ControlServer, run_control
from .gateway import GatewayServer, run_gateway
from .scheduler import Scheduler
from .service import Citadel
from .util import iso_time


LOGGER = logging.getLogger("citadel.server")


class Runtime:
    """Own the gateway, control listener and scheduler for a clean shutdown."""

    def __init__(self, service: Citadel, with_scheduler: bool = True):
        self.service = service
        self.with_scheduler = with_scheduler
        self.gateway: Optional[GatewayServer] = None
        self.control: Optional[ControlServer] = None
        self.scheduler: Optional[Scheduler] = None
        self.node_agent: Optional[Any] = None

    def start(self) -> "Runtime":
        self.service.initialize()
        role = self.service.config.fleet.role
        gateway = None
        try:
            if role != "center":
                gateway = GatewayServer(self.service)
                thread = threading.Thread(target=gateway.serve_forever, name="citadel-gateway", daemon=True)
                thread.start()
                self.gateway = gateway
            control = ControlServer(self.service)
            control_thread = threading.Thread(
                target=control.serve_forever, name="citadel-control", daemon=True
            )
            control_thread.start()
            self.control = control
        except Exception:
            if gateway is not None:
                gateway.shutdown()
                gateway.server_close()
            self.service.close()
            raise
        if self.with_scheduler:
            self.scheduler = Scheduler(self.service)
            self.scheduler.start()
        if role == "node":
            from .fleet import NodeAgent

            self.node_agent = NodeAgent(self.service)
            self.node_agent.start()
        return self

    def stop(self) -> None:
        if self.node_agent is not None:
            self.node_agent.stop()
            self.node_agent = None
        if self.scheduler is not None:
            self.scheduler.stop()
            self.scheduler = None
        if self.gateway is not None:
            self.gateway.shutdown()
            self.gateway.server_close()
            self.gateway = None
        if self.control is not None:
            self.control.shutdown()
            self.control.server_close()
            self.control = None
        self.service._log(
            "keep",
            "system.stopped",
            "info",
            "Citadel 停止",
            action="stop",
            details={},
            ts=self.service.clock(),
        )
        self.service.close()


def run_until_interrupted(service: Citadel, with_scheduler: bool = True) -> None:
    runtime = Runtime(service, with_scheduler=with_scheduler)
    try:
        runtime.start()
    except OSError as exc:
        raise SystemExit(
            "端口绑定失败：%s。请改用 --gateway-port / --control-port，或停止占用端口的进程。" % exc
        ) from exc
    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    previous_int = signal.getsignal(signal.SIGINT)
    previous_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    role = service.config.fleet.role
    print("", flush=True)
    print("Citadel Security Operations v%s · %s · role=%s" % (
        __version__,
        service.config.mode,
        role,
    ))
    if role != "center":
        print("  Gateway: %s" % service.gateway_url)
    print("  Console: %s" % service.control_url)
    if role == "center":
        print("  Center: waiting for edge nodes to enroll")
        print("  Enrollment token file: %s" % service.config.enrollment_token_path)
        print("  Print token: python -m citadel node-enrollment-token")
    if role == "node":
        print("  Edge center: %s" % (service.config.fleet.center_url or "—"))
    print("  One-time login (contains local token, do not forward):")
    print("  %s" % service.login_url)
    print("  Press Ctrl+C to stop.")
    print("", flush=True)
    try:
        while not stop_event.wait(0.5):
            pass
    finally:
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)
        runtime.stop()
        print("Citadel 已停止。", flush=True)
