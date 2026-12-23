from __future__ import annotations

import base64
import ipaddress
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urljoin, urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .config import FeedsConfig
from .rules import RuleValidationError, validate_custom_pack, validate_sample_expectations
from .util import canonical_json, parse_time, sha256_hex


class FeedError(ValueError):
    pass


@dataclass
class FeedBundle:
    manifest: Dict[str, Any]
    manifest_sha256: str
    version: int
    generated_at: float
    ips: List[Dict[str, Any]]
    rules_pack: Dict[str, Any]
    source: str


class FeedFetcher:
    """Fetch, verify and validate a signed declarative feed.

    Nothing in a feed is executable. The only accepted artifacts are IP
    entries and whitelisted WAF regex rules. Hash + Ed25519 verification both
    happen before any state is changed.
    """

    def __init__(
        self,
        config: FeedsConfig,
        manifest_location: str,
        root: Path,
        demo: bool,
        max_bytes: int = 1_048_576,
    ):
        self.config = config
        self.manifest_location = manifest_location
        self.root = root
        self.demo = demo
        self.max_bytes = max_bytes

    @staticmethod
    def _safe_name(name: str) -> str:
        if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in {".", ".."}:
            raise FeedError("unsafe feed artifact name")
        if Path(name).name != name:
            raise FeedError("unsafe feed artifact name")
        return name

    def _read(self, location: str, max_bytes: int) -> bytes:
        parsed = urlparse(location)
        try:
            if parsed.scheme in {"http", "https"}:
                request = urllib.request.Request(
                    location, headers={"User-Agent": "Citadel/0.1 threat-feed-sync"}
                )
                with urllib.request.urlopen(request, timeout=15) as response:
                    data = response.read(max_bytes + 1)
            elif parsed.scheme == "file":
                data = Path(urllib.request.url2pathname(parsed.path)).read_bytes()
            else:
                data = Path(location).read_bytes()
        except (OSError, urllib.error.URLError, ValueError) as exc:
            raise FeedError("cannot fetch feed artifact: %s" % exc) from exc
        if len(data) > max_bytes:
            raise FeedError("feed artifact exceeds size limit")
        return data

    def _child_location(self, name: str) -> str:
        parsed = urlparse(self.manifest_location)
        if parsed.scheme in {"http", "https", "file"}:
            base = self.manifest_location
            if not base.endswith("/"):
                base = base.rsplit("/", 1)[0] + "/"
            return urljoin(base, name)
        return str(Path(self.manifest_location).parent / name)

    def _public_key(self) -> Ed25519PublicKey:
        if self.config.public_key is None:
            raise FeedError("feeds.public_key is not configured")
        try:
            key = serialization.load_pem_public_key(self.config.public_key.read_bytes())
        except (OSError, ValueError) as exc:
            raise FeedError("cannot load feed public key") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise FeedError("feed public key must be Ed25519")
        return key

    def fetch(self) -> FeedBundle:
        manifest_raw = self._read(self.manifest_location, self.max_bytes)
        try:
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FeedError("manifest is not valid UTF-8 JSON") from exc
        if not isinstance(manifest, dict) or manifest.get("schema") != 1:
            raise FeedError("unsupported manifest schema")
        signature_b64 = manifest.get("signature")
        if not isinstance(signature_b64, str):
            raise FeedError("manifest signature is missing")
        try:
            signature = base64.b64decode(signature_b64, validate=True)
        except (ValueError, TypeError) as exc:
            raise FeedError("manifest signature is not valid base64") from exc
        unsigned = {key: value for key, value in manifest.items() if key != "signature"}
        try:
            self._public_key().verify(signature, canonical_json(unsigned))
        except InvalidSignature as exc:
            raise FeedError("manifest signature verification failed") from exc

        version = manifest.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version < 0:
            raise FeedError("manifest version must be a non-negative integer")
        try:
            generated_at = parse_time(str(manifest.get("generated_at", "")))
        except ValueError as exc:
            raise FeedError("manifest generated_at is invalid") from exc
        files = manifest.get("files")
        if not isinstance(files, list) or not files or len(files) > 8:
            raise FeedError("manifest needs a bounded files array")

        ip_payload: Any = None
        rules_payload: Any = None
        seen_names = set()
        total_bytes = 0
        for item in files:
            if not isinstance(item, dict):
                raise FeedError("manifest file entry must be an object")
            name = self._safe_name(item.get("name", ""))
            if name in seen_names:
                raise FeedError("duplicate feed artifact")
            seen_names.add(name)
            expected_hash = str(item.get("sha256", "")).lower()
            if len(expected_hash) != 64:
                raise FeedError("feed artifact hash is invalid")
            data = self._read(self._child_location(name), self.max_bytes)
            total_bytes += len(data)
            if total_bytes > self.max_bytes * 4:
                raise FeedError("feed bundle exceeds size budget")
            if sha256_hex(data) != expected_hash:
                raise FeedError("feed artifact hash mismatch: %s" % name)
            try:
                payload = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise FeedError("feed artifact is not valid JSON: %s" % name) from exc
            if not isinstance(payload, dict) or payload.get("schema") != 1:
                raise FeedError("feed artifact has an unsupported schema: %s" % name)
            kind = item.get("kind")
            if kind == "ip_feed":
                ip_payload = payload
            elif kind == "rule_pack":
                rules_payload = payload
            else:
                raise FeedError("unknown feed artifact kind: %r" % kind)

        if ip_payload is None or rules_payload is None:
            raise FeedError("feed must contain an ip_feed and a rule_pack")
        ips = self._validate_ips(ip_payload)
        try:
            validate_custom_pack(rules_payload)
            validate_sample_expectations(rules_payload)
        except RuleValidationError as exc:
            raise FeedError("rule pack rejected: %s" % exc) from exc
        return FeedBundle(
            manifest=manifest,
            manifest_sha256=sha256_hex(manifest_raw),
            version=version,
            generated_at=generated_at,
            ips=ips,
            rules_pack=rules_payload,
            source=str(manifest.get("feed") or "unnamed-feed")[:80],
        )

    def _validate_ips(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        entries = payload.get("entries")
        if not isinstance(entries, list) or len(entries) > 10000:
            raise FeedError("ip_feed entries must be an array of at most 10000 items")
        parsed: List[Dict[str, Any]] = []
        for item in entries:
            if not isinstance(item, dict):
                raise FeedError("each IP feed entry must be an object")
            try:
                address = ipaddress.ip_address(str(item.get("ip", "")).strip())
            except ValueError as exc:
                raise FeedError("ip_feed contains an invalid address") from exc
            try:
                expires_at = parse_time(str(item.get("expires_at", "")))
            except ValueError as exc:
                raise FeedError("ip_feed entry has an invalid expiry") from exc
            tags = item.get("tags", [])
            if not isinstance(tags, list):
                raise FeedError("ip_feed tags must be an array")
            tags = [str(tag)[:40] for tag in tags[:8]]
            reason = str(item.get("reason") or ("威胁情报命中：" + "、".join(tags) if tags else "威胁情报命中"))
            parsed.append(
                {
                    "ip": str(address),
                    "expires_at": expires_at,
                    "expires_time": str(item.get("expires_at")),
                    "score": int(item.get("score", 90)),
                    "tags": tags,
                    "reason": reason[:200],
                }
            )
        return parsed


def sign_unsigned_manifest(unsigned_manifest: Dict[str, Any], private_key_pem: bytes) -> Dict[str, Any]:
    """Small helper used by tests and scripts; signing stays outside the service."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(private_key_pem, password=None)
    signature = key.sign(canonical_json(unsigned_manifest))
    signed = dict(unsigned_manifest)
    signed["signature"] = base64.b64encode(signature).decode("ascii")
    return signed
