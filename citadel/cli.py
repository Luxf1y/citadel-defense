from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .config import Config, default_config_path, load_config
from .server import run_until_interrupted
from .service import Citadel
from .simulator import Simulator
from .util import SEVERITY_ORDER


def _config_from_args(args: argparse.Namespace) -> Config:
    path = Path(args.config).expanduser() if args.config else default_config_path()
    return load_config(path)


def _service_from_args(args: argparse.Namespace) -> Citadel:
    config = _config_from_args(args)
    if getattr(args, "gateway_port", None) is not None:
        config.gateway.port = int(args.gateway_port)
    if getattr(args, "control_port", None) is not None:
        config.control.port = int(args.control_port)
    return Citadel(config)


def _print_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def _live_overview(config: Config) -> Optional[Dict[str, Any]]:
    """Read the running service's view when possible (keeps in-memory risk scores)."""
    try:
        token = config.token_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not token:
        return None
    connection = http.client.HTTPConnection(config.control.host, config.control.port, timeout=1.5)
    try:
        connection.request(
            "GET",
            "/api/overview",
            headers={"Authorization": "Bearer " + token, "Connection": "close"},
        )
        response = connection.getresponse()
        body = response.read(4 * 1024 * 1024)
        if response.status != 200:
            return None
        value = json.loads(body.decode("utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        connection.close()


def cmd_serve(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    run_until_interrupted(service, with_scheduler=not args.no_scheduler)
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        result = service.sync_feed(trigger="cli")
        print(result.get("message") or result.get("error") or result.get("status"))
        return 0 if result.get("ok") else 1
    finally:
        service.close()


def cmd_status(args: argparse.Namespace) -> int:
    config = _config_from_args(args)
    if getattr(args, "gateway_port", None) is not None:
        config.gateway.port = int(args.gateway_port)
    if getattr(args, "control_port", None) is not None:
        config.control.port = int(args.control_port)
    live = _live_overview(config)
    service: Optional[Citadel] = None
    if live is None:
        service = Citadel(config)
        overview = service.overview()
    else:
        overview = live
    try:
        if args.json:
            _print_json(overview)
            return 0
        stats = overview["stats"]
        source = "实时控制台" if live is not None else "离线数据库快照"
        print("Citadel Security Operations v%s · %s 模式 · 态势：%s · %s" % (
            overview["version"], overview["mode"], overview["threat"]["label"], source
        ))
        print("近 24 小时：请求 %d，拦截/限流/诱捕 %d，高危事件 %d，自动封禁 %d" % (
            stats["requests_24h"], stats["blocked_24h"], stats["high_events_24h"], stats["auto_bans_24h"]
        ))
        print("封禁名册：%d 个生效 · 风险来源：%d" % (stats["active_bans"], stats["risk_sources"]))
        print("")
        for layer in overview["layers"]:
            print("  %-6s %-6s  %s" % (layer["name"], layer["status"], layer["detail"]))
        print("")
        print("控制台：%s" % overview["urls"]["control"])
        print("受保护入口：%s" % overview["urls"]["gateway"])
        return 0
    finally:
        if service is not None:
            service.close()


def cmd_ban(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        ban = service.ban_ip(args.ip, minutes=args.minutes, reason=args.reason)
        print("已封禁 %s，到期时间 %s；%s" % (ban["ip"], ban["expires_time"], ban.get("enforcement", "")))
        return 0
    finally:
        service.close()


def cmd_unban(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        result = service.unban_ip(args.ip)
        print("已解封 %s" % args.ip if result.get("ok") else result.get("error", "解封失败"))
        return 0 if result.get("ok") else 1
    finally:
        service.close()


def cmd_events(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        items = service.list_events(limit=args.limit, ip=args.ip, min_severity=args.severity)
        if args.json:
            _print_json(items)
            return 0
        for item in items:
            local = datetime.fromtimestamp(item["ts"]).astimezone().strftime("%m-%d %H:%M:%S")
            ip = item.get("ip") or "-"
            print("%s  %-8s %-10s %-15s %s" % (local, item["severity"], item["layer"], ip, item["message"]))
        return 0
    finally:
        service.close()


def cmd_integrity(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        if args.action == "init":
            result = service.integrity.build_baseline()
        elif args.action == "check":
            result = service.run_integrity_check()
        else:
            result = service.integrity.status()
        _print_json(result)
        if args.action == "check" and result.get("status") == "changed":
            return 2
        return 0
    finally:
        service.close()


def cmd_evidence(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        payload = service.export_evidence(args.ip)
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        if args.out:
            out = Path(args.out).expanduser()
            out.write_text(text + "\n", encoding="utf-8")
            print("证据包已写入 %s（%d 条事件）" % (out, len(payload["events"])))
        else:
            print(text)
        return 0
    finally:
        service.close()


def cmd_simulate(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        simulator = Simulator(service)
        result = simulator.run(args.kind, args.ip)
        _print_json(result)
        return 0 if result.get("ok") else 1
    finally:
        service.close()


def cmd_login(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        if args.rotate:
            service.rotate_token()
            print("已轮换控制台令牌，旧会话立即失效。")
        print(service.login_url)
        return 0
    finally:
        service.close()


def cmd_enforcement_check(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        _print_json(service.enforcement_summary())
        return 0
    finally:
        service.close()


def cmd_node_enrollment_token(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        if service.config.fleet.role != "center":
            print("错误：此命令只能在 fleet.role=center 的配置上使用。", file=sys.stderr)
            return 2
        token = service.ensure_enrollment_token(rotate=args.rotate)
        if args.rotate:
            print("已轮换节点入网令牌；已入网节点使用各自的节点令牌，不受影响。", file=sys.stderr)
        print(token)
        return 0
    finally:
        service.close()


def cmd_nodes(args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    try:
        if args.json:
            _print_json({"nodes": service.list_nodes(), "summary": service.fleet_summary()})
            return 0
        nodes = service.list_nodes()
        if not nodes:
            print("尚无节点。请在中心打印节点入网令牌，并在节点配置 fleet.role=node 后启动。")
            return 0
        print("%-18s %-12s %-10s %-22s %s" % ("NODE", "STATUS", "VERSION", "LAST SEEN", "HOSTNAME"))
        for node in nodes:
            print("%-18s %-12s %-10s %-22s %s" % (
                node["name"], node["status"], node["version"] or "-",
                node["last_seen_time"] or "-", node["hostname"] or "-",
            ))
        summary = service.fleet_summary()
        print("\n%d total · %d online · policy revision %d" % (
            summary["total"], summary["online"], summary["policy_revision"]
        ))
        return 0
    finally:
        service.close()


def cmd_doctor(args: argparse.Namespace) -> int:
    path = Path(args.config).expanduser() if args.config else default_config_path()
    print("Python %s · %s · %s" % (platform.python_version(), platform.system(), platform.machine()))
    try:
        import cryptography

        print("[ok] cryptography %s" % cryptography.__version__)
    except Exception as exc:
        print("[!!] cryptography 不可用：%s" % exc)
    try:
        config = load_config(path)
        print("[ok] 配置：%s（%s 模式）" % (path, config.mode))
    except ValueError as exc:
        print("[!!] 配置无效：%s" % exc)
        return 1
    if config.mode == "demo":
        print("[i] 当前为 loopback 演练模式；控制台与网关只绑定本机。")
    if config.feeds.public_key is None:
        print("[!!] 未配置情报公钥")
    elif not config.feeds.public_key.is_file():
        print("[!!] 找不到情报公钥：%s" % config.feeds.public_key)
    else:
        print("[ok] 情报公钥：%s" % config.feeds.public_key)
    missing = [str(p) for p in config.integrity.watch_paths if not p.exists()]
    if missing:
        print("[!!] 完整性监控路径不存在：%s" % ", ".join(missing))
    elif config.integrity.enabled:
        print("[ok] 完整性监控：%d 个路径" % len(config.integrity.watch_paths))
    if config.enforcement.mode == "dry_run":
        print("[i] 内核封禁关闭（dry_run）：封禁只在网关层生效，这是默认安全设置。")
    else:
        from .enforcement import PfEnforcer

        preflight = PfEnforcer(config.enforcement).preflight()
        print("[%s] PF 预检：%s" % ("ok" if preflight["ok"] else "!!", preflight["message"]))
    print("提示：需先运行 serve，再执行 simulate。")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="citadel",
        description="Citadel Security Operations — 本地主动防御网关与安全运营控制台（Python 3.9+，cryptography）",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def with_config(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
        p.add_argument("--config", default=None, help="配置文件；省略时使用项目自带 config.demo.json")
        return p

    serve = with_config(sub.add_parser("serve", help="启动受保护网关、控制台与后台调度"))
    serve.add_argument("--gateway-port", type=int, default=None, help="覆盖 gateway.port")
    serve.add_argument("--control-port", type=int, default=None, help="覆盖 control.port")
    serve.add_argument("--no-scheduler", action="store_true", help="不启动自动同步/完整性调度（调试用）")
    serve.set_defaults(func=cmd_serve)

    sync = with_config(sub.add_parser("sync", help="立即拉取、验签并应用情报与规则"))
    sync.set_defaults(func=cmd_sync)

    status = with_config(sub.add_parser("status", help="查看当前防卫态势摘要"))
    status.add_argument("--json", action="store_true")
    status.add_argument("--gateway-port", type=int, default=None, help="覆盖 gateway.port")
    status.add_argument("--control-port", type=int, default=None, help="覆盖 control.port")
    status.set_defaults(func=cmd_status)

    ban = with_config(sub.add_parser("ban", help="手动封禁一个公网 IP（demo 可用文档地址）"))
    ban.add_argument("ip")
    ban.add_argument("--minutes", type=int, default=60)
    ban.add_argument("--reason", default="管理员手动封禁")
    ban.set_defaults(func=cmd_ban)

    unban = with_config(sub.add_parser("unban", help="解除某个 IP 的生效封禁"))
    unban.add_argument("ip")
    unban.set_defaults(func=cmd_unban)

    events = with_config(sub.add_parser("events", help="查看事件流"))
    events.add_argument("--limit", type=int, default=20)
    events.add_argument("--ip")
    events.add_argument("--severity", choices=list(SEVERITY_ORDER))
    events.add_argument("--json", action="store_true")
    events.set_defaults(func=cmd_events)

    integrity = with_config(sub.add_parser("integrity", help="主机文件完整性"))
    integrity.add_argument("action", choices=["init", "check", "status"])
    integrity.set_defaults(func=cmd_integrity)

    evidence = with_config(sub.add_parser("evidence", help="导出某 IP 的脱敏攻击证据包"))
    evidence.add_argument("ip")
    evidence.add_argument("--out")
    evidence.set_defaults(func=cmd_evidence)

    simulate = with_config(sub.add_parser("simulate", help="向正在运行的本地演示网关发起训练流量"))
    simulate.add_argument("kind", choices=["sqli", "traversal", "scanner", "honeypot", "rate", "normal"])
    simulate.add_argument("--ip")
    simulate.set_defaults(func=cmd_simulate)

    login = with_config(sub.add_parser("login-url", help="显示控制台一键登录链接"))
    login.add_argument("--rotate", action="store_true", help="先轮换令牌，使已有会话失效")
    login.set_defaults(func=cmd_login)

    enrollment = with_config(
        sub.add_parser("node-enrollment-token", help="显示中心控制台的节点入网令牌")
    )
    enrollment.add_argument("--rotate", action="store_true", help="轮换入网令牌（已入网节点不受影响）")
    enrollment.set_defaults(func=cmd_node_enrollment_token)

    nodes = with_config(sub.add_parser("nodes", help="列出中心的注册节点"))
    nodes.add_argument("--json", action="store_true")
    nodes.set_defaults(func=cmd_nodes)

    enf = with_config(sub.add_parser("enforcement-check", help="查看当前封禁驱动及预检结果"))
    enf.set_defaults(func=cmd_enforcement_check)

    doctor = with_config(sub.add_parser("doctor", help="检查运行依赖和配置"))
    doctor.set_defaults(func=cmd_doctor)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 130
    except (ValueError, FileNotFoundError) as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
