from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Callable, Optional

from citadel.config import Config, load_config
from citadel.service import Citadel


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class FakeClock:
    def __init__(self, value: float = 1_800_000_000.0):
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def make_config(tmp_path: Path, *, feeds: bool = False, site_body: str = "<h1>Protected demo site</h1>") -> Config:
    raw = json.loads((PROJECT_ROOT / "config.demo.json").read_text(encoding="utf-8"))
    site = tmp_path / "site.html"
    site.write_text(site_body, encoding="utf-8")
    raw["data_dir"] = str(tmp_path / "data")
    raw["gateway"]["port"] = 0
    raw["gateway"]["demo_site"] = str(site)
    raw["control"]["port"] = 0
    raw["integrity"]["enabled"] = False
    raw["integrity"]["watch_paths"] = []
    raw["feeds"]["enabled"] = False
    raw["feeds"]["public_key"] = None
    raw["gateway"]["trust_client_ip_header"] = True
    config = Config.from_mapping(raw, tmp_path)
    if feeds:
        copy_feeds(tmp_path / "feeds")
        config.feeds.enabled = True
        config.feeds.manifest = str(tmp_path / "feeds" / "manifest.json")
        config.feeds.public_key = tmp_path / "feeds" / "demo_public.pem"
    return config


def copy_feeds(destination: Path) -> Path:
    if destination.exists():
        return destination
    shutil.copytree(PROJECT_ROOT / "feeds", destination)
    return destination


def make_service(
    tmp_path: Path,
    *,
    clock: Optional[Callable[[], float]] = None,
    feeds: bool = False,
    site_body: str = "<h1>Protected demo site</h1>",
) -> Citadel:
    return Citadel(make_config(tmp_path, feeds=feeds, site_body=site_body), clock=clock)
