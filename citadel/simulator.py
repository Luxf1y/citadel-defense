from __future__ import annotations

import http.client
from typing import Any, Dict, List, Optional, Tuple

from .service import Citadel
from .util import iso_time


DEMO_IPS = {
    "sqli": "203.0.113.66",
    "traversal": "203.0.113.67",
    "scanner": "203.0.113.68",
    "honeypot": "203.0.113.69",
    "rate": "203.0.113.70",
    "normal": "203.0.113.60",
}


class Simulator:
    """Local-only traffic drill. It never contacts an IP or host outside the gateway."""

    def __init__(self, service: Citadel):
        if not service.config.demo:
            raise ValueError("演练器只能在 demo 模式下使用")
        self.service = service

    def _request(
        self,
        ip: str,
        method: str,
        target: str,
        user_agent: str = "Mozilla/5.0 (Citadel local drill)",
        body: Optional[bytes] = None,
    ) -> Tuple[int, Dict[str, str]]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.service.config.gateway.port, timeout=15
        )
        headers = {
            "Host": "127.0.0.1:%d" % self.service.config.gateway.port,
            "User-Agent": user_agent,
            "X-Citadel-Client-IP": ip,
            "Connection": "close",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            response.read()
            return response.status, {key.lower(): value for key, value in response.getheaders()}
        finally:
            connection.close()

    def run(self, kind: str, ip: Optional[str] = None) -> Dict[str, Any]:
        if kind not in DEMO_IPS:
            raise ValueError("未知的演练类型")
        client_ip = ip or DEMO_IPS[kind]
        results: List[Dict[str, Any]] = []
        try:
            if kind == "sqli":
                status, headers = self._request(
                    client_ip,
                    "GET",
                    "/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
                )
                results.append({"status": status, "layer": headers.get("x-citadel-layer", "")})
            elif kind == "traversal":
                status, headers = self._request(
                    client_ip, "GET", "/download?file=..%2F..%2Fetc%2Fpasswd"
                )
                results.append({"status": status, "layer": headers.get("x-citadel-layer", "")})
            elif kind == "scanner":
                status, headers = self._request(
                    client_ip,
                    "GET",
                    "/",
                    user_agent="sqlmap/1.8.2#stable (https://sqlmap.org)",
                )
                results.append({"status": status, "layer": headers.get("x-citadel-layer", "")})
            elif kind == "honeypot":
                status, headers = self._request(client_ip, "GET", "/.env")
                results.append({"status": status, "layer": headers.get("x-citadel-layer", "")})
            elif kind == "rate":
                attempts = self.service.config.protection.rate_capacity + 10
                for _ in range(attempts):
                    status, headers = self._request(client_ip, "GET", "/")
                    results.append(
                        {"status": status, "layer": headers.get("x-citadel-layer", "")}
                    )
            else:
                status, headers = self._request(client_ip, "GET", "/")
                results.append({"status": status, "layer": headers.get("x-citadel-layer", "")})
        except (OSError, http.client.HTTPException) as exc:
            return {
                "ok": False,
                "kind": kind,
                "ip": client_ip,
                "error": "无法连接本地网关：%s" % exc,
            }

        counts: Dict[str, int] = {}
        for item in results:
            key = str(item["status"])
            counts[key] = counts.get(key, 0) + 1
        ban = self.service.store.get_ban(client_ip, now=self.service.clock())
        new_ban = bool(ban and ban["active"])
        summary = self._summary(kind, results, new_ban)
        result = {
            "ok": True,
            "kind": kind,
            "label": {
                "sqli": "SQL 注入探测",
                "traversal": "目录穿越",
                "scanner": "扫描器指纹",
                "honeypot": "瓮城诱饵",
                "rate": "护城河高频请求",
                "normal": "正常访客",
            }[kind],
            "ip": client_ip,
            "status_counts": counts,
            "statuses": [item["status"] for item in results],
            "requests_sent": len(results),
            "active_ban": new_ban,
            "summary": summary,
            "at": iso_time(self.service.clock()),
        }
        self.service._log(
            "keep",
            "simulation.completed",
            "info",
            "本地演练完成：%s（%s）" % (result["label"], client_ip),
            ip=client_ip,
            action="simulate",
            details={
                "kind": kind,
                "status_counts": counts,
                "requests_sent": len(results),
                "active_ban": new_ban,
            },
            ts=self.service.clock(),
        )
        self.service.sync_enforcement()
        return result

    @staticmethod
    def _summary(kind: str, results: List[Dict[str, Any]], active_ban: bool) -> str:
        statuses = [item["status"] for item in results]
        if kind == "normal":
            return "正常访客被放行（HTTP 200）" if 200 in statuses else "正常请求被拦截，请检查规则"
        if active_ban and kind == "rate":
            return "令牌桶耗尽并累积风险，IP 已被自动封禁；后续请求转为 403"
        if active_ban:
            return "命中防御层并达到阈值，IP 已被自动封禁"
        if 403 in statuses:
            return "请求已被拦截，但风险分尚未达到封禁阈值（再次演练同一类型可累积）"
        if 429 in statuses:
            return "已触发限流，风险分继续累积"
        if kind == "honeypot" and 200 in statuses:
            return "已进入瓮城诱饵并收到伪造响应"
        return "请求已送到本地网关，请查看事件流"
