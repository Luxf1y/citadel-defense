#!/usr/bin/env bash
# One version update = one tested commit, annotated tag, and atomic GitHub push.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
  echo "用法: ./scripts/release.sh patch|minor|major|X.Y.Z \"更新说明\" [--dry-run]" >&2
  echo "例如: ./scripts/release.sh patch \"修复情报同步\" " >&2
}

if [[ $# -lt 2 ]]; then usage; exit 2; fi
BUMP="$1"
SUMMARY="$2"
DRY_RUN=0
if [[ "${3:-}" == "--dry-run" ]]; then DRY_RUN=1; fi
if [[ -z "$SUMMARY" ]]; then echo "更新说明不能为空" >&2; exit 2; fi

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "当前目录不是 Git 仓库" >&2; exit 1
fi
if ! git remote get-url origin >/dev/null 2>&1; then
  echo "缺少 origin 远端" >&2; exit 1
fi
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [[ "$BRANCH" != "main" ]]; then
  echo "请在 main 分支发布（当前为 ${BRANCH}）" >&2; exit 1
fi
if [[ "$DRY_RUN" == "0" ]] && ! git diff --quiet; then
  echo "检测到未暂存改动；发布脚本会把它们一并提交，故先中止。请先检查并提交/暂存或清理改动。" >&2
  exit 1
fi

# On macOS, command-line tools do not automatically use the system proxy.
# Remember the system HTTPS proxy for the final push (not for local tests).
PROXY_TO_USE="${HTTPS_PROXY:-${https_proxy:-}}"
if [[ -z "${HTTPS_PROXY:-}" && -z "${https_proxy:-}" ]] && command -v scutil >/dev/null 2>&1; then
  PROXY_HOST="$(scutil --proxy 2>/dev/null | awk '/HTTPSProxy/ {print $3; exit}')"
  PROXY_PORT="$(scutil --proxy 2>/dev/null | awk '/HTTPSPort/ {print $3; exit}')"
  if [[ -n "$PROXY_HOST" && -n "$PROXY_PORT" ]]; then
    PROXY_TO_USE="http://$PROXY_HOST:$PROXY_PORT"
  fi
fi

read -r OLD NEW < <(python3 - "$BUMP" <<'PY'
import re, sys
from pathlib import Path
part = sys.argv[1]
init_path = Path("citadel/__init__.py")
py_path = Path("pyproject.toml")
text_init = init_path.read_text(encoding="utf-8")
text_py = py_path.read_text(encoding="utf-8")
m = re.search(r'__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', text_init)
if not m:
    raise SystemExit("无法读取 citadel/__init__.py 的版本")
old = m.group(1)
a, b, c = map(int, old.split("."))
if part == "patch":
    new = f"{a}.{b}.{c + 1}"
elif part == "minor":
    new = f"{a}.{b + 1}.0"
elif part == "major":
    new = f"{a + 1}.0.0"
elif re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", part):
    new = part
else:
    raise SystemExit("版本参数必须是 patch、minor、major 或 X.Y.Z")
if new == old:
    raise SystemExit("新版本必须不同于当前版本 " + old)
init_path.write_text(text_init.replace(old, new, 1), encoding="utf-8")
text_py, count = re.subn(r'(?m)^version = "[0-9]+\.[0-9]+\.[0-9]+"$', f'version = "{new}"', text_py, count=1)
if count != 1:
    raise SystemExit("无法更新 pyproject.toml 的版本")
py_path.write_text(text_py, encoding="utf-8")
print(old, new)
PY
)

if [[ -z "${NEW:-}" ]]; then
  echo "版本号解析失败" >&2; exit 1
fi
if git rev-parse -q --verify "refs/tags/v$NEW" >/dev/null; then
  echo "tag v$NEW 已存在，不能重复发布" >&2; exit 1
fi

echo "Citadel 发布: v$OLD -> v$NEW"
echo "更新说明: $SUMMARY"
if [[ "$DRY_RUN" == "1" ]]; then
  echo "[dry-run] 已更新版本文件；接下来会运行测试、提交、打 tag 并推送。"
  echo "[dry-run] 不执行测试/提交/推送；请用 git diff 检查后恢复或正式发布。"
  exit 0
fi

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PYTHON="$ROOT/.venv/bin/python"
else
  PYTHON="python3"
fi

echo "-- 运行完整测试 --"
PYTHONDONTWRITEBYTECODE=1 "$PYTHON" -m pytest -q -p no:cacheprovider
echo "-- 提交与打标签 --"
git add -A
git commit -m "release: v$NEW — $SUMMARY"
git tag -a "v$NEW" -m "Citadel v$NEW — $SUMMARY"

echo "-- 推送到 GitHub --"
# Use a proxy only when one was explicitly provided by the environment; the
# system proxy on macOS is detected above. Localhost is always bypassed so the
# push environment can never affect local preview/test traffic.
if [[ -n "$PROXY_TO_USE" ]]; then
  export HTTPS_PROXY="$PROXY_TO_USE" HTTP_PROXY="$PROXY_TO_USE"
  export https_proxy="$PROXY_TO_USE" http_proxy="$PROXY_TO_USE"
fi
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}localhost,127.0.0.1,::1"
export no_proxy="$NO_PROXY"
# Large pushes over HTTP/2 can lose their Authorization header on the POST.
# Use HTTP/1.1 and a large post buffer so the push stays in one authenticated request.
git -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push --atomic origin main "refs/tags/v$NEW"
echo "已发布 v$NEW: $(git remote get-url origin)"
