from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .config import IntegrityConfig
from .store import Store
from .util import iso_time


def _hash_file(path: Path, max_bytes: int) -> Optional[Dict[str, Any]]:
    try:
        stat = path.stat()
    except OSError:
        return None
    if not path.is_file() or path.is_symlink() or stat.st_size > max_bytes:
        return None
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return None
    return {"sha256": digest.hexdigest(), "size": stat.st_size, "mtime_ns": stat.st_mtime_ns}


class IntegrityMonitor:
    """SHA-256 baseline for a bounded set of local "inner wall" files."""

    def __init__(
        self,
        config: IntegrityConfig,
        baseline_path: Path,
        store: Store,
        root: Path,
        clock: Callable[[], float] = time.time,
    ):
        self.config = config
        self.baseline_path = Path(baseline_path)
        self.store = store
        self.root = Path(root)
        self.clock = clock

    def _display(self, path: str) -> str:
        try:
            return str(Path(path).relative_to(self.root))
        except ValueError:
            return path

    def _watch_paths_display(self) -> List[str]:
        return [self._display(str(path)) for path in self.config.watch_paths]

    def _candidate_files(self) -> List[Path]:
        found: List[Path] = []
        for watch in self.config.watch_paths:
            if not watch.exists():
                continue
            if watch.is_file():
                found.append(watch)
                continue
            for current_root, dirs, files in os.walk(watch, followlinks=False):
                dirs[:] = [d for d in dirs if d not in self.config.ignore_names]
                for name in files:
                    if name in self.config.ignore_names:
                        continue
                    found.append(Path(current_root) / name)
        # Deterministic ordering makes baseline diffs reproducible.
        return sorted(set(found), key=lambda item: str(item))

    def scan(self) -> Dict[str, Dict[str, Any]]:
        entries: Dict[str, Dict[str, Any]] = {}
        for path in self._candidate_files():
            info = _hash_file(path, self.config.max_file_bytes)
            if info is not None:
                entries[str(path.resolve())] = info
        return entries

    def load_baseline(self) -> Optional[Dict[str, Dict[str, Any]]]:
        try:
            raw = json.loads(self.baseline_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict) or raw.get("schema") != 1:
            return None
        entries = raw.get("entries")
        return entries if isinstance(entries, dict) else None

    def build_baseline(self, now: Optional[float] = None) -> Dict[str, Any]:
        stamp = self.clock() if now is None else now
        entries = self.scan()
        payload = {"schema": 1, "generated_at": iso_time(stamp), "entries": entries}
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.baseline_path.with_suffix(self.baseline_path.suffix + ".tmp")
        temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temp, self.baseline_path)
        status = {
            "status": "baseline" if entries else "not_configured",
            "checked_at": iso_time(stamp),
            "summary": "已建立完整性基线" if entries else "尚未配置监控路径",
            "files": len(entries),
            "watch_paths": self._watch_paths_display(),
            "added": [],
            "removed": [],
            "modified": [],
            "signature": "",
        }
        self.store.set_meta("integrity_status", status)
        self.store.add_event(
            layer="inner_wall",
            type="integrity.baseline",
            severity="info",
            ip=None,
            action="baseline",
            message="已为 %d 个文件建立 SHA-256 完整性基线" % len(entries),
            details={"files": len(entries), "watch_paths": [self._display(str(p)) for p in self.config.watch_paths]},
            ts=stamp,
        )
        return status

    def ensure_baseline(self) -> bool:
        if not self.config.enabled:
            return False
        if self.load_baseline() is None:
            self.build_baseline()
            return True
        return False

    def check(self, now: Optional[float] = None) -> Dict[str, Any]:
        stamp = self.clock() if now is None else now
        if not self.config.enabled:
            return {
                "status": "disabled",
                "checked_at": iso_time(stamp),
                "summary": "文件完整性监控已关闭",
                "files": 0,
                "watch_paths": self._watch_paths_display(),
                "added": [],
                "removed": [],
                "modified": [],
                "signature": "",
            }
        baseline = self.load_baseline()
        if baseline is None:
            return self.build_baseline(now=stamp)
        current = self.scan()
        added = sorted(set(current) - set(baseline))
        removed = sorted(set(baseline) - set(current))
        modified = sorted(
            path
            for path in set(current) & set(baseline)
            if current[path].get("sha256") != baseline[path].get("sha256")
        )
        changed = bool(added or removed or modified)
        names = {
            "added": [self._display(path) for path in added],
            "removed": [self._display(path) for path in removed],
            "modified": [self._display(path) for path in modified],
        }
        signature_raw = json.dumps(names, ensure_ascii=False, sort_keys=True)
        previous = self.store.get_meta("integrity_status") or {}
        status = {
            "status": "changed" if changed else "clean",
            "checked_at": iso_time(stamp),
            "summary": (
                "检测到文件完整性变化：新增 %d、删除 %d、修改 %d"
                % (len(added), len(removed), len(modified))
                if changed
                else "文件完整性正常：%d 个文件均与基线一致" % len(current)
            ),
            "files": len(current),
            "watch_paths": self._watch_paths_display(),
            "added": names["added"][:50],
            "removed": names["removed"][:50],
            "modified": names["modified"][:50],
            "signature": hashlib.sha256(signature_raw.encode("utf-8")).hexdigest() if changed else "",
        }
        self.store.set_meta("integrity_status", status)
        if changed and status["signature"] != previous.get("signature"):
            self.store.add_event(
                layer="inner_wall",
                type="integrity.changed",
                severity="critical",
                ip=None,
                action="alert",
                message="文件完整性告警：" + status["summary"],
                details={
                    "added": names["added"][:50],
                    "removed": names["removed"][:50],
                    "modified": names["modified"][:50],
                },
                ts=stamp,
            )
        return status

    def status(self) -> Dict[str, Any]:
        if not self.config.enabled:
            return {
                "status": "disabled",
                "summary": "文件完整性监控已关闭",
                "files": 0,
                "watch_paths": self._watch_paths_display(),
            }
        result = self.store.get_meta("integrity_status") or {
            "status": "pending",
            "summary": "等待首次完整性检查",
            "files": 0,
        }
        result["watch_paths"] = self._watch_paths_display()
        return result
