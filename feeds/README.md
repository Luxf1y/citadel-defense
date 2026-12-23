# Demo feed keys — public test fixture

`demo_private.pem` is intentionally checked into this public repository. It is
only a **demo signing key** used to reproduce the signed-feed workflow offline.
It is not a secret and must never be used to sign production threat feeds.

For a real deployment:

1. Run `python3 scripts/generate_feed_keys.py` with private/public output paths
   outside this repository.
2. Keep the private key offline (never in a web root or Git repository).
3. Point `feeds.public_key` in the production config at the new public key and
   publish a freshly signed manifest from a trusted HTTPS source.

The service verifies Ed25519 signatures over the canonical manifest, plus
SHA-256 hashes for every referenced artifact. A production feed must use a
different key pair from the one in this directory.
