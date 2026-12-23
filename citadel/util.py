from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def utc_now() -> float:
    return time.time()


def iso_time(ts: Optional[float] = None) -> str:
    value = utc_now() if ts is None else ts
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_time(value: str) -> float:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_loopback_host(host: str) -> bool:
    if host in {"localhost", ""}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def valid_ip(value: str) -> str:
    """Return a canonical IP string, raising ValueError for anything else."""
    return str(ipaddress.ip_address(value.strip()))


def redact_excerpt(value: str, limit: int = 512) -> str:
    """Keep a short, non-secret-bearing evidence excerpt."""
    import re

    text = value[:limit]
    text = re.sub(
        r"(?i)(password|passwd|pwd|token|secret|authorization|api[_-]?key)(\s*[=:]\s*)([^&\s,;]+)",
        r"\1\2[redacted]",
        text,
    )
    return text


def pick(d: Dict[str, Any], key: str, default: Any) -> Any:
    value = d.get(key, default)
    return default if value is None else value


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def chunks(items: Iterable[str], size: int = 500) -> Iterable[list]:
    bucket = []
    for item in items:
        bucket.append(item)
        if len(bucket) == size:
            yield bucket
            bucket = []
    if bucket:
        yield bucket

