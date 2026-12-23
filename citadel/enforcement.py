from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from .config import EnforcementConfig


class EnforcementError(RuntimeError):
    pass


@dataclass
class EnforcementResult:
    mode: str
    applied: int
    would_apply: int
    detail: str
    skipped: int = 0


class DryRunEnforcer:
    """Default driver: the gateway enforces bans, the host kernel is untouched."""

    mode = "dry_run"

    def apply(self, ips: Sequence[str]) -> EnforcementResult:
        return EnforcementResult(
            mode=self.mode,
            applied=0,
            would_apply=len(ips),
            detail="网关层封禁生效；未修改系统防火墙（dry_run）",
        )

    def describe(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "label": "网关层封禁（dry_run）",
            "kernel_blocking": False,
            "note": "封禁在当前网关立即生效；系统级 PF 防火墙未启用。",
        }

    def preflight(self) -> Dict[str, Any]:
        return {"ok": True, "message": "dry_run 无需特权"}


class PfEnforcer:
    """Optional macOS PF anchor driver.

    The operator must install the anchor snippet into /etc/pf.conf first. This
    class only replaces the dedicated table; it never rewrites pf.conf.
    """

    mode = "pf"

    def __init__(
        self,
        config: EnforcementConfig,
        runner: Callable[..., Any] = subprocess.run,
        pf_conf: str = "/etc/pf.conf",
        anchor_dir: str = "/etc/pf.anchors",
        pfctl: Optional[str] = None,
        euid: Optional[int] = None,
    ):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", config.pf_anchor):
            raise EnforcementError("invalid pf anchor name")
        if not re.fullmatch(r"[a-zA-Z0-9_]{1,64}", config.pf_table):
            raise EnforcementError("invalid pf table name")
        self.anchor = config.pf_anchor
        self.table = config.pf_table
        self.runner = runner
        self.pf_conf_path = pf_conf
        self.anchor_path = "%s/%s" % (anchor_dir.rstrip("/"), self.anchor)
        self.pfctl = pfctl or shutil.which("pfctl") or "/sbin/pfctl"
        self.euid = os.geteuid() if euid is None else euid

    def preflight(self) -> Dict[str, Any]:
        if self.euid != 0:
            return {"ok": False, "message": "启用 PF 封禁需要以 root 运行 Citadel"}
        if not os.path.exists(self.pfctl):
            return {"ok": False, "message": "找不到 pfctl"}
        try:
            main = open(self.pf_conf_path, encoding="utf-8").read()
        except OSError as exc:
            return {"ok": False, "message": "无法读取 %s: %s" % (self.pf_conf_path, exc)}
        if not re.search(r'^\s*anchor\s+"%s"' % re.escape(self.anchor), main, re.MULTILINE):
            return {
                "ok": False,
                "message": "主规则集尚未引用 anchor \"%s\"；请按 ops/macos/README.md 安装" % self.anchor,
            }
        if not os.path.isfile(self.anchor_path):
            return {"ok": False, "message": "找不到 PF anchor 文件：%s" % self.anchor_path}
        return {"ok": True, "message": "PF anchor 已就绪"}

    @staticmethod
    def _routable(ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return bool(address.is_global)

    def apply(self, ips: Sequence[str]) -> EnforcementResult:
        preflight = self.preflight()
        if not preflight["ok"]:
            raise EnforcementError(preflight["message"])
        safe_ips: List[str] = []
        seen = set()
        skipped = 0
        for ip in ips:
            if not self._routable(ip):
                skipped += 1
                continue
            if ip not in seen:
                seen.add(ip)
                safe_ips.append(ip)
        if safe_ips:
            command = [
                self.pfctl,
                "-a",
                self.anchor,
                "-t",
                self.table,
                "-T",
                "replace",
                "-f",
                "-",
            ]
            input_text = "\n".join(safe_ips) + "\n"
        else:
            command = [self.pfctl, "-a", self.anchor, "-t", self.table, "-T", "flush"]
            input_text = None
        try:
            completed = self.runner(
                command,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise EnforcementError("PF table update failed: %s" % exc) from exc
        if int(completed.returncode) != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            raise EnforcementError("PF table update failed: %s" % detail[:300])
        return EnforcementResult(
            mode=self.mode,
            applied=len(safe_ips),
            would_apply=len(safe_ips),
            detail="PF 表 %s 已替换为 %d 条入站封禁" % (self.table, len(safe_ips)),
            skipped=skipped,
        )

    def describe(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "label": "macOS PF 入站封禁",
            "kernel_blocking": True,
            "note": "同时由网关和 PF 生效；PF 仅丢弃入站流量，不拦截出站连接。",
        }


def make_enforcer(config: EnforcementConfig) -> Any:
    if config.mode == "pf":
        return PfEnforcer(config)
    return DryRunEnforcer()
