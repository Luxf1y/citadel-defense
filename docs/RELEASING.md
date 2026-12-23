# 发布与版本推送

目标：**每完成一版更新，就提交一次、打一个标签并推送一次。**

## 标准流程

正常改代码、跑测试，并把这一版的功能改动先正常提交到 `main` 之后，在项目根目录：

```bash
./scripts/release.sh patch "修复了某个问题"
```

版本参数：

- `patch`：0.1.0 → 0.1.1（向后兼容修复）
- `minor`：0.1.0 → 0.2.0（新增功能）
- `major`：0.1.0 → 1.0.0（不兼容变更）
- `X.Y.Z`：显式指定版本，例如 `1.2.3`

脚本只允许在 `main` 分支工作，且要求没有未暂存改动，避免把无关的本地变更混入发布。它依次执行：

1. 同时更新 `citadel/__init__.py` 与 `pyproject.toml` 的版本号；
2. 运行完整 Pytest 套件；失败即中止，不提交、不推送；
3. `git add -A`、`git commit`；
4. 创建 annotated tag：`vX.Y.Z`；
5. `git push --atomic origin main "refs/tags/vX.Y.Z"` —— 分支和标签一起成功或一起失败。

脚本在 macOS 上会读取系统 HTTPS 代理并用于最后的 `git push`，不会把代理环境带进本地测试；推送固定使用 HTTP/1.1 与较大的 `http.postBuffer`，以规避本机 Git 在 HTTP/2 或大型请求体下推送时出现的 401 问题。

需要先配置好 Git 提交身份、GitHub 凭据和 `origin`。本项目使用 `gh auth login` 管理的凭据助手时，git 推送可以自动刷新 GitHub CLI 的过期 token。

## 预演与恢复

```bash
./scripts/release.sh patch "只检查版本更新计划" --dry-run
git diff
git checkout -- citadel/__init__.py pyproject.toml
```

`--dry-run` 会把版本号写入文件供检查，但不运行测试、不提交、不推送；检查完请按上面的命令恢复版本文件。

如果推送中途网络失败（原子推送会保证要么全部成功、要么全部未推），确认状态后重试：

```bash
git push --atomic origin main "refs/tags/vX.Y.Z"
```

如果提交已经成功但 tag 创建失败，先 `git tag -a vX.Y.Z -m "Citadel vX.Y.Z"`，再推送。

## 硬性规则

- 不要把 `.citadel-data/`、`.venv/`、`.cache/`、浏览器历史或任何真实 token 提交到仓库。
- `feeds/demo_private.pem` 是公开的演示签名密钥，**不可用于生产**；生产情报必须使用独立的新密钥。
- 不强制推送（`git push --force`）到 `main`。
- 每次版本更新只通过本脚本推送一次；不要用多个脚本分别 push 分支和 tag。
- 若一次发布失败在 push 阶段，先确认原子推送是否已成功，再重试同一条推送；不要重复执行会再次 bump 版本的脚本。
- 版本号来源只有 `citadel/__init__.py` 和 `pyproject.toml`，保持一致。
