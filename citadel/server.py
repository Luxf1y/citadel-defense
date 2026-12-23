from __future__ import annotations

import logging
import signal
import threading
from typing import Any, Dict, Optional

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

    def start(self) -> "Runtime":
        self.service.initialize()
        gateway = None
        try:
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
        return self

    def stop(self) -> None:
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
    print("", flush=True)
    print("  ╔══════════════════════════════════════════════════════════════╗")
    print("  ║                    城 防   C I T A D E L                      ║")
    print("  ╚══════════════════════════════════════════════════════════════╝")
    print("  模式：%s    封禁驱动：%s" % (service.config.mode, service.config.enforcement.mode))
    print("  受保护入口：%s" % service.gateway_url)
    print("  控制台：%s" % service.control_url)
    print("  一键登录（含本机令牌，请勿转发）：")
    print("  %s" % service.login_url)
    print("  按 Ctrl+C 停止。")
    print("", flush=True)
    try:
        while not stop_event.wait(0.5):
            pass
    finally:
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)
        runtime.stop()
        print("Citadel 已停止。", flush=True)
