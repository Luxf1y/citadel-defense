#!/usr/bin/env python3
"""Sign the local demo feed (or a staging directory) with an Ed25519 key."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from citadel.feeds import sign_unsigned_manifest  # noqa: E402
from citadel.util import iso_time, sha256_hex, utc_now  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="为 feeds 目录生成并签署 manifest.json")
    parser.add_argument("--dir", default=str(ROOT / "feeds"), help="包含 malicious_ips.json 与 waf_rules.json 的目录")
    parser.add_argument("--private-key", default=str(ROOT / "feeds" / "demo_private.pem"))
    parser.add_argument("--version", type=int, default=None, help="单调递增版本号；省略则现有版本 + 1")
    parser.add_argument("--feed", default="citadel-demo")
    args = parser.parse_args()

    directory = Path(args.dir).resolve()
    manifest_path = directory / "manifest.json"
    if args.version is None:
        try:
            old = json.loads(manifest_path.read_text(encoding="utf-8"))
            version = int(old.get("version", 0)) + 1
        except (OSError, ValueError, TypeError):
            version = int(utc_now())
    else:
        version = args.version
    files = []
    for name, kind in (("malicious_ips.json", "ip_feed"), ("waf_rules.json", "rule_pack")):
        raw = (directory / name).read_bytes()
        files.append({"name": name, "kind": kind, "sha256": sha256_hex(raw)})
    unsigned = {
        "schema": 1,
        "feed": args.feed,
        "version": version,
        "generated_at": iso_time(),
        "files": files,
    }
    key_bytes = Path(args.private_key).read_bytes()
    signed = sign_unsigned_manifest(unsigned, key_bytes)
    manifest_path.write_text(json.dumps(signed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("已签署 %s（version=%d）" % (manifest_path, version))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

