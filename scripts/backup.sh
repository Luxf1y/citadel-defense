#!/usr/bin/env bash
# Consistent SQLite backup while the service is running (uses SQLite's online backup API).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="${CITADEL_DATA_DIR:-$ROOT/.citadel-data}"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="${1:-$ROOT/backups/citadel-$STAMP}"

if [[ ! -f "$DATA_DIR/citadel.db" ]]; then
  echo "未找到数据库：$DATA_DIR/citadel.db" >&2
  exit 1
fi
umask 077
mkdir -p "$OUT"

python3 - "$DATA_DIR" "$OUT" <<'PY'
import os, shutil, sqlite3, sys
from pathlib import Path

src_dir = Path(sys.argv[1])
out = Path(sys.argv[2])
src = sqlite3.connect("file:%s?mode=ro" % (src_dir / "citadel.db"), uri=True)
dst = sqlite3.connect(str(out / "citadel.db"))
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
for name in ("admin_token", "integrity_baseline.json"):
    source = src_dir / name
    if source.is_file():
        shutil.copy2(source, out / name)
        os.chmod(out / name, 0o600)
print(out)
PY
echo "备份完成：${OUT}（包含数据库在线快照、admin_token、完整性基线；请妥善保管）"
