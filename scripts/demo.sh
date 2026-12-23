#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv --system-site-packages
  if ! .venv/bin/python -c "import cryptography" >/dev/null 2>&1; then
    .venv/bin/python -m pip install -r requirements.txt
  fi
fi

exec .venv/bin/python -m citadel serve "$@"
