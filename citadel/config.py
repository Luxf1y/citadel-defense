from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .util import is_loopback_host


@dataclass
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    upstream: Optional[str] = None
    demo_site: Optional[Path] = None
    trust_client_ip_header: bool = False
    trusted_proxies: List[str] = field(default_factory=list)
    max_body_bytes: int = 65536


@dataclass
class ControlConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    allow_remote: bool = False


@dataclass
class ProtectionConfig:
    auto_ban: bool = True
    ban_threshold: int = 80
    score_window_seconds: int = 900
    ban_minutes: int = 30
    max_ban_minutes: int = 1440
    allowlist: List[str] = field(default_factory=list)
    rate_capacity: int = 12
    rate_refill_per_second: float = 0.25
    tarpit_enabled: bool = True
    tarpit_delay_ms: int = 350
    honeypot_paths: List[str] = field(default_factory=list)


@dataclass
class IntegrityConfig:
    enabled: bool = True
    watch_paths: List[Path] = field(default_factory=list)
    interval_seconds: int = 30
    max_file_bytes: int = 1_048_576
    ignore_names: List[str] = field(
        default_factory=lambda: [".DS_Store", "__pycache__", ".git", ".citadel-data", ".venv"]
    )


@dataclass
class FeedsConfig:
    enabled: bool = True
    manifest: str = "feeds/manifest.json"
    public_key: Optional[Path] = None
    sync_seconds: int = 300
    max_download_bytes: int = 1_048_576
    initial_sync: bool = True


@dataclass
class BeaconConfig:
    webhook_url: Optional[str] = None
    min_severity: str = "high"
    cooldown_seconds: int = 30


@dataclass
class EnforcementConfig:
    mode: str = "dry_run"
    pf_anchor: str = "com.citadel"
    pf_table: str = "citadel_blocklist"


@dataclass
class FleetConfig:
    """Center / edge-node coordination. Standalone instances leave this disabled."""

    role: str = "standalone"
    center_url: Optional[str] = None
    name: Optional[str] = None
    enrollment_token: Optional[str] = None
    enrollment_token_file: Optional[Path] = None
    sync_seconds: int = 15
    batch_size: int = 100
    timeout_seconds: int = 10
    verify_tls: bool = True
    ca_file: Optional[Path] = None


@dataclass
class Config:
    mode: str
    root: Path
    data_dir: Path
    gateway: GatewayConfig
    control: ControlConfig
    protection: ProtectionConfig
    integrity: IntegrityConfig
    feeds: FeedsConfig
    beacon: BeaconConfig
    enforcement: EnforcementConfig
    retention_days: int = 14
    fleet: FleetConfig = field(default_factory=FleetConfig)

    @property
    def demo(self) -> bool:
        return self.mode == "demo"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "citadel.db"

    @property
    def token_path(self) -> Path:
        return self.data_dir / "admin_token"

    @property
    def baseline_path(self) -> Path:
        return self.data_dir / "integrity_baseline.json"

    @property
    def node_credentials_path(self) -> Path:
        return self.data_dir / "node_credentials.json"

    @property
    def enrollment_token_path(self) -> Path:
        return self.data_dir / "node_enrollment_token"

    @property
    def manifest_location(self) -> str:
        parsed = urlparse(self.feeds.manifest)
        if parsed.scheme in {"http", "https"}:
            return self.feeds.manifest
        path = Path(self.feeds.manifest)
        if not path.is_absolute():
            path = self.root / path
        return str(path)

    @classmethod
    def from_mapping(cls, raw: Dict[str, Any], root: Path) -> "Config":
        root = root.resolve()
        mode = str(raw.get("mode", "production")).lower()
        if mode not in {"demo", "production"}:
            raise ValueError("mode must be 'demo' or 'production'")

        data_dir_raw = raw.get("data_dir", ".citadel-data")
        data_dir = Path(data_dir_raw)
        if not data_dir.is_absolute():
            data_dir = root / data_dir

        gateway_raw = dict(raw.get("gateway") or {})
        demo_site_raw = gateway_raw.get("demo_site")
        demo_site = None
        if demo_site_raw:
            demo_site = Path(demo_site_raw)
            if not demo_site.is_absolute():
                demo_site = root / demo_site
        gateway = GatewayConfig(
            host=str(gateway_raw.get("host", "127.0.0.1")),
            port=int(gateway_raw.get("port", 8080)),
            upstream=gateway_raw.get("upstream") or None,
            demo_site=demo_site,
            trust_client_ip_header=bool(gateway_raw.get("trust_client_ip_header", False)),
            trusted_proxies=[str(x) for x in gateway_raw.get("trusted_proxies", [])],
            max_body_bytes=int(gateway_raw.get("max_body_bytes", 65536)),
        )
        if gateway.upstream:
            parsed = urlparse(gateway.upstream)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("gateway.upstream must be an http(s) URL")

        control_raw = dict(raw.get("control") or {})
        control = ControlConfig(
            host=str(control_raw.get("host", "127.0.0.1")),
            port=int(control_raw.get("port", 8787)),
            allow_remote=bool(control_raw.get("allow_remote", False)),
        )
        _validate_cidrs(gateway.trusted_proxies)
        if not is_loopback_host(control.host) and not (control.allow_remote and mode == "production"):
            raise ValueError(
                "control.host must remain loopback unless control.allow_remote=true in production mode"
            )

        prot_raw = dict(raw.get("protection") or {})
        protection = ProtectionConfig(
            auto_ban=bool(prot_raw.get("auto_ban", True)),
            ban_threshold=int(prot_raw.get("ban_threshold", 80)),
            score_window_seconds=int(prot_raw.get("score_window_seconds", 900)),
            ban_minutes=int(prot_raw.get("ban_minutes", 30)),
            max_ban_minutes=int(prot_raw.get("max_ban_minutes", 1440)),
            allowlist=[str(x) for x in prot_raw.get("allowlist", [])],
            rate_capacity=int(prot_raw.get("rate_capacity", 12)),
            rate_refill_per_second=float(prot_raw.get("rate_refill_per_second", 0.25)),
            tarpit_enabled=bool(prot_raw.get("tarpit_enabled", True)),
            tarpit_delay_ms=int(prot_raw.get("tarpit_delay_ms", 350)),
            honeypot_paths=[str(x) for x in prot_raw.get("honeypot_paths", [])],
        )
        if protection.ban_threshold <= 0 or protection.ban_minutes <= 0:
            raise ValueError("protection thresholds and ban duration must be positive")
        if protection.rate_capacity < 1 or protection.rate_refill_per_second < 0:
            raise ValueError("invalid rate-limit settings")
        _validate_cidrs(protection.allowlist)
        if mode == "demo":
            if not is_loopback_host(gateway.host):
                raise ValueError("demo mode must bind the gateway to loopback")
            if not gateway.trust_client_ip_header:
                raise ValueError("demo mode requires trust_client_ip_header=true for synthetic client IPs")
        if gateway.trust_client_ip_header and not (mode == "demo" and is_loopback_host(gateway.host)):
            raise ValueError("trust_client_ip_header is only allowed in loopback demo mode")

        integ_raw = dict(raw.get("integrity") or {})
        watch_paths = []
        for item in integ_raw.get("watch_paths", []):
            path = Path(item)
            if not path.is_absolute():
                path = root / path
            watch_paths.append(path)
        integrity = IntegrityConfig(
            enabled=bool(integ_raw.get("enabled", True)),
            watch_paths=watch_paths,
            interval_seconds=int(integ_raw.get("interval_seconds", 30)),
            max_file_bytes=int(integ_raw.get("max_file_bytes", 1_048_576)),
            ignore_names=[str(x) for x in integ_raw.get("ignore_names", [".DS_Store", "__pycache__", ".git", ".citadel-data", ".venv"])],
        )

        feeds_raw = dict(raw.get("feeds") or {})
        public_key_raw = feeds_raw.get("public_key")
        public_key = None
        if public_key_raw:
            public_key = Path(public_key_raw)
            if not public_key.is_absolute():
                public_key = root / public_key
        feeds = FeedsConfig(
            enabled=bool(feeds_raw.get("enabled", True)),
            manifest=str(feeds_raw.get("manifest", "feeds/manifest.json")),
            public_key=public_key,
            sync_seconds=int(feeds_raw.get("sync_seconds", 300)),
            max_download_bytes=int(feeds_raw.get("max_download_bytes", 1_048_576)),
            initial_sync=bool(feeds_raw.get("initial_sync", True)),
        )

        beacon_raw = dict(raw.get("beacon") or {})
        beacon = BeaconConfig(
            webhook_url=beacon_raw.get("webhook_url"),
            min_severity=str(beacon_raw.get("min_severity", "high")),
            cooldown_seconds=int(beacon_raw.get("cooldown_seconds", 30)),
        )
        if beacon.webhook_url:
            parsed = urlparse(beacon.webhook_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("beacon.webhook_url must be an http(s) URL")

        enf_raw = dict(raw.get("enforcement") or {})
        enforcement = EnforcementConfig(
            mode=str(enf_raw.get("mode", "dry_run")),
            pf_anchor=str(enf_raw.get("pf_anchor", "com.citadel")),
            pf_table=str(enf_raw.get("pf_table", "citadel_blocklist")),
        )
        if enforcement.mode not in {"dry_run", "pf"}:
            raise ValueError("enforcement.mode must be dry_run or pf")

        fleet_raw = dict(raw.get("fleet") or {})
        fleet_role = str(fleet_raw.get("role", "standalone")).lower()
        if fleet_role not in {"standalone", "center", "node"}:
            raise ValueError("fleet.role must be standalone, center or node")
        center_url = str(fleet_raw.get("center_url") or "").strip().rstrip("/") or None
        if center_url:
            parsed_center = urlparse(center_url)
            if parsed_center.scheme not in {"http", "https"} or not parsed_center.hostname:
                raise ValueError("fleet.center_url must be an http(s) URL")
        enrollment_token = str(fleet_raw.get("enrollment_token") or "").strip() or None
        enrollment_file_raw = fleet_raw.get("enrollment_token_file")
        enrollment_token_file: Optional[Path] = None
        if enrollment_file_raw:
            enrollment_token_file = Path(enrollment_file_raw)
            if not enrollment_token_file.is_absolute():
                enrollment_token_file = root / enrollment_token_file
        ca_file_raw = fleet_raw.get("ca_file")
        ca_file: Optional[Path] = None
        if ca_file_raw:
            ca_file = Path(ca_file_raw)
            if not ca_file.is_absolute():
                ca_file = root / ca_file
        try:
            fleet_sync = int(fleet_raw.get("sync_seconds", 15))
            fleet_batch = int(fleet_raw.get("batch_size", 100))
            fleet_timeout = int(fleet_raw.get("timeout_seconds", 10))
        except (TypeError, ValueError) as exc:
            raise ValueError("fleet numeric settings are invalid") from exc
        if not 1 <= fleet_sync <= 3600:
            raise ValueError("fleet.sync_seconds must be between 1 and 3600")
        if not 1 <= fleet_batch <= 200:
            raise ValueError("fleet.batch_size must be between 1 and 200")
        if not 1 <= fleet_timeout <= 120:
            raise ValueError("fleet.timeout_seconds must be between 1 and 120")
        if fleet_role == "node":
            if not center_url:
                raise ValueError("fleet.role=node requires fleet.center_url")
            if not enrollment_token and enrollment_token_file is None:
                raise ValueError("fleet.role=node requires fleet.enrollment_token or fleet.enrollment_token_file")
        fleet = FleetConfig(
            role=fleet_role,
            center_url=center_url,
            name=str(fleet_raw.get("name") or "").strip() or None,
            enrollment_token=enrollment_token,
            enrollment_token_file=enrollment_token_file,
            sync_seconds=fleet_sync,
            batch_size=fleet_batch,
            timeout_seconds=fleet_timeout,
            verify_tls=bool(fleet_raw.get("verify_tls", True)),
            ca_file=ca_file,
        )

        return cls(
            mode=mode,
            root=root,
            data_dir=data_dir,
            gateway=gateway,
            control=control,
            protection=protection,
            integrity=integrity,
            feeds=feeds,
            beacon=beacon,
            enforcement=enforcement,
            retention_days=int(raw.get("retention_days", 14)),
            fleet=fleet,
        )


def _validate_cidrs(values: List[str]) -> None:
    for value in values:
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError("invalid allowlist network: %s" % value) from exc


def load_config(path: Path) -> Config:
    path = path.resolve()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("cannot load config %s: %s" % (path, exc)) from exc
    if not isinstance(raw, dict):
        raise ValueError("config root must be a JSON object")
    return Config.from_mapping(_expand_env(raw), path.parent)


_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env(value: Any) -> Any:
    """Small ${VAR} / ${VAR:-default} expansion for deployment-friendly configs."""
    if isinstance(value, dict):
        return {key: _expand_env(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand_env(item) for item in value]
    if isinstance(value, str):
        def replace(match: "re.Match[str]") -> str:
            return os.environ.get(match.group(1), match.group(2) or "")

        return _ENV_PATTERN.sub(replace, value)
    return value


def default_config_path() -> Path:
    return Path(__file__).resolve().parent.parent / "config.demo.json"
