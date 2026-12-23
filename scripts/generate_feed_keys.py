#!/usr/bin/env python3
"""Generate a fresh Ed25519 feed key pair. Use the demo pair only for local drills."""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--private-out", default="feed_private.pem")
    parser.add_argument("--public-out", default="feed_public.pem")
    args = parser.parse_args()
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    Path(args.private_out).write_bytes(private_pem)
    try:
        os.chmod(args.private_out, 0o600)
    except OSError:
        pass
    Path(args.public_out).write_bytes(public_pem)
    print("私钥：%s（请离线保管，绝不要放进 Web 根目录）" % args.private_out)
    print("公钥：%s（写入 feeds.public_key）" % args.public_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
