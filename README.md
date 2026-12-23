# 城防 Citadel

> 六层城防，一体联动。  
> 外层御敌，内层守心；主动，而不失克制。

公开仓库：[github.com/Luxf1y/citadel-defense](https://github.com/Luxf1y/citadel-defense)

一个可以在本机直接运行的**分层主动防御系统**：网关层自动封禁、风险评分、WAF、令牌桶限流、诱饵响应、文件完整性基线、签名情报与规则自动更新，以及一个可以亲眼看到攻防过程的本地控制台。

![城防 Citadel 控制台总览](docs/screenshots/dashboard.png)

> 界面实拍。左侧是六层城防地图与实时告警，顶部是演练态势。当前截图来自 **demo 演练模式**，封禁只在本地网关层生效。

## 先读：安全边界

这个项目**不会**、也不能“打回去”：

- 不扫描外部目标，不执行漏洞利用，不发起 DDoS 或任何外发攻击；
- 不向第三方发送“反击包”，也不把攻击者的 IP 放进任何出站连接；
- 不做自动回滚文件、不执行下载的代码、不自动修改主机防火墙主配置。

你提到的“受到攻击后主动反击”，在这里落成了更安全、可逆、可审计的**主动反制**：

1. 风险分达标后**自动封禁**并在下一请求立即拦截；
2. 把攻击者引入**瓮城诱饵**，得到纯虚构的 `.env`/登录页并消耗时间；
3. 对命中 WAF/诱饵的请求施加可配置的 **Tarpit 延迟**；
4. 自动**取证**、留痕并可选推送 Webhook；
5. 封禁 IP 可同步到可选的 macOS PF 入站表（默认关闭）。

这些能力只在本地、只针对自己保护的入口；不把战火带出城。

## 已实现的功能

| 能力 | 说明 |
|---|---|
| 外墙 · 封禁名册 | 活跃封禁在最前拦截（403）；支持手动、自动、签名情报三种来源 |
| 外墙 · WAF | 12 条不可被情报覆盖的核心规则 + 6 条可自动更新的情报规则；SQLi、XSS、目录穿越、命令注入、扫描器 UA、Log4Shell 等 |
| 护城河 · 限流 | 每来源令牌桶，超限返回 429 与 `Retry-After`，同时累计风险分 |
| 瓮城 · 诱饵 | 触碰 `/.env`、`/admin`、`/wp-login.php` 等路径，返回虚构配置/登录页并直接高危计分 |
| 内墙 · 完整性 | SHA-256 基线；检测新增、删除、修改；高危告警；不自动覆盖基线 |
| 烽火台 · 告警 | 控制台事件流、过滤搜索、可选 Webhook 批量推送与冷却 |
| 帅帐 · 签名情报 | Ed25519 验签 + SHA-256 文件校验 + 版本防回滚 + 规则良性自测 + 事务应用 |
| 自动更新 | 启动同步一次；调度器每 300 秒（可配）自动拉取规则和 IP 情报；版本降级会被拒绝 |
| 自动封禁 | 风险分 ≥ 80 自动封禁；24 小时内重复违规时长翻倍，上限 24 小时；默认 30 分钟起 |
| 安全护栏 | 白名单、回环/私网/链路本地/组播永远不封；生产模式只接受全局地址 |
| 控制面 | 仅 loopback 的带令牌控制台；CSP、HTML 转义、请求体上限、令牌只在标签页 sessionStorage |
| 演练场 | 6 种只发往 `127.0.0.1` 的本机训练流量，使用 RFC 5737/3849 文档地址，绝不接触真实公网目标 |
| 证据导出 | `evidence IP --out file.json` 导出截断、脱敏的请求摘要与封禁上下文 |
| 可选主机封禁 | macOS PF 独立 anchor/table 驱动；默认 `dry_run`，需管理员手动安装与 root 启用 |
| VS Code 集成 | Python 解释器、Pytest、任务、F5 调试配置、推荐扩展 |

## 一分钟启动

环境：macOS（本机已验证）或 Linux，Python 3.9+，`cryptography`。安装过程不需要编译。

```bash
git clone https://github.com/Luxf1y/citadel-defense.git
cd citadel-defense
./scripts/demo.sh
```

首次运行会：

1. 如有必要创建 `.venv`（使用系统已安装的包；缺少 `cryptography` 时执行 `pip install -r requirements.txt`）；
2. 为 `demo_site/` 建立 SHA-256 完整性基线；
3. 自动读取并验证 `feeds/manifest.json` 的 Ed25519 签名；
4. 启动受保护入口 `http://127.0.0.1:8080` 与控制台 `http://127.0.0.1:8787`；
5. 在终端打印带 `#token=` 的**一键登录链接**。

打开那个链接即可进入控制台。令牌保存在 `.citadel-data/admin_token`，权限 600；随时可以用以下命令重新打印：

```bash
.venv/bin/python -m citadel login-url
```

> 不要把带令牌的链接发给别人。桌面会话被锁定时服务不受影响；解锁后重新打开链接即可。

如果端口被占用：

```bash
./scripts/demo.sh --gateway-port 8081 --control-port 8788
```

重新开始一轮干净演练（先停止服务）：

```bash
mv .citadel-data ".citadel-data.backup.$(date +%s)"
./scripts/demo.sh
```

## 在演练场里看一遍

打开控制台的「本地演练场」，按顺序点：

1. **正常访客** → HTTP 200，证明不是“一刀切”拦截；
2. **触碰诱饵入口** → 一次点按返回假 `.env`（HTTP 200），同时自动封禁 `203.0.113.69`；再访问同一来源将被外墙 403；
3. **SQL 注入探测** → 第一次 403、风险 45；再点一次达到 90，触发自动封禁；
4. **令牌桶洪水** → 一次点击连发 22 个本机请求，状态从 `200` → `429` → `403`；
5. 看「封禁名册」的自动封禁条目，看「烽火事件流」里的 `rule_ids`、风险分和证据摘要；
6. 在「封禁名册」解封某个演练 IP，再回到演练场即可重试。

演练使用的固定文档来源地址：

| 场景 | 虚构来源 IP | 预期 |
|---|---|---|
| 正常访客 | `203.0.113.60` | 200 |
| SQL 注入 | `203.0.113.66` | 首次 403/45 分；再次触发自动封禁 |
| 目录穿越 | `203.0.113.67` | 首次 403/45 分 |
| 扫描器 UA | `203.0.113.68` | 首次 403/60 分 |
| 瓮城诱饵 | `203.0.113.69` | 200 假响应 + 自动封禁 |
| 令牌桶洪水 | `203.0.113.70` | 200 → 429 → 403，自动封禁 |

这些地址都是 RFC 5737 文档保留地址，演练流量的目标永远是 `127.0.0.1`。**没有对外发包。**

![本地演练场](docs/screenshots/drill.png)

## 六层城防

| 城防层 | 代码里的层 | 做什么 | 产生什么 |
|---|---|---|---|
| 护城河 | `moat` | 每来源令牌桶限流；WAF/诱饵命中时短延迟 | `429`、`request.throttled`、风险 +15 |
| 外墙 | `outer_wall` | 活跃封禁 + WAF + 403 | `request.blocked`、`ban.auto`、403 |
| 瓮城 | `barbican` | 诱饵入口、假凭据、假后台 | `request.deceived`、风险 +100、很快自动封禁 |
| 内墙 | `inner_wall` | SHA-256 文件完整性周期巡检 | `integrity.changed`（critical）、不自动回滚 |
| 烽火台 | `beacon` | 全量事件流；高危事件 Webhook 推送 | `events` 表、可选外部告警 |
| 帅帐 | `keep` | 签名情报、规则自动更新、手动封禁、审计、证据导出 | `feed.applied`、`ban.manual` 等 |

更细的时序、阈值与安全模型见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 自动情报与规则更新

本地演练包在 `feeds/`：

- `malicious_ips.json`：3 个文档地址 IP 情报；
- `waf_rules.json`：6 条补充 WAF 规则（PHPUnit、云凭据文件、备份文件、SVG XSS、GraphQL 探测等）；
- `manifest.json`：Ed25519 签名清单；
- `demo_public.pem` / `demo_private.pem`：**仅演练用**的密钥对。

应用流程（`citadel/service.py:sync_feed`）：

1. 读清单、验 Ed25519 签名；
2. 对每个附件验 SHA-256；
3. 检查版本必须 ≥ 已应用版本（回滚/降级拒绝）；
4. IP 只能进白名单/护栏允许的地址；
5. 规则只允许声明式字段和受限正则，并由内置良性样本自测；
6. SQLite 事务内应用；失败不会污染旧状态；成功后立即重建 WAF 规则引擎并同步封禁驱动。

手动测试自动更新：

```bash
.venv/bin/python -m citadel sync
```

制作一个更新的签名包（演练密钥）：

```bash
# 编辑 feeds/waf_rules.json 或 feeds/malicious_ips.json 后：
.venv/bin/python scripts/sign_feed.py
.venv/bin/python -m citadel sync
```

`sign_feed.py` 默认把版本号在旧清单基础上 +1，并重新计算两个文件的 SHA-256。服务端会拒绝任何未经重新签名的修改、降级版本或不安全规则。

正式部署必须生成新密钥：

```bash
python3 scripts/generate_feed_keys.py --private-out /secure/location/feed_private.pem --public-out feed_public.pem
```

将 `feeds.public_key` 指向公钥，把私钥离线保存，绝不放进 Web 根目录或仓库。

清单示例：

```json
{
  "schema": 1,
  "feed": "citadel-demo",
  "version": 2026122201,
  "generated_at": "2026-12-22T09:00:00Z",
  "files": [
    {"name": "malicious_ips.json", "kind": "ip_feed", "sha256": "…"},
    {"name": "waf_rules.json", "kind": "rule_pack", "sha256": "…"}
  ],
  "signature": "…"
}
```

## 可选：macOS PF 内核封禁

默认 `config.demo.json` 的 `enforcement.mode` 是 `dry_run`：封禁只在当前网关生效，**没有修改 macOS 防火墙**。这是最安全、也足够复现所有演练的设置。

若要让 PF 丢下来自封禁 IP 的入站流量：

1. 阅读 [ops/macos/README.md](ops/macos/README.md)，手动把独立 anchor 引用到 `/etc/pf.conf`；
2. 生产配置设置 `enforcement.mode = "pf"` 与 `mode = "production"`；
3. 以 root 启动：`sudo .venv/bin/python -m citadel serve --config config.production.json`；
4. 用 `.venv/bin/python -m citadel enforcement-check` 查看预检与表状态。

PF 规则只有 `block drop in quick from <citadel_blocklist> to any`。驱动只替换自己的表，不会重写 `/etc/pf.conf`，不会阻断出站连接。若 anchor 不存在、主配置未引用或不是 root，它会明确记录 `system.enforcement_error`，不会假装生效。

**我没有在这台机器上启用 PF**。相关驱动单元测试通过，但未做本机 root/PF 联调。

## 配置速查

两个完整配置：

- `config.demo.json`：loopback 演练模式，开启文档地址演练、假站和诱饵；
- `config.example.json`：生产模板，包含占位符路径、HTTPS 情报源和 `dry_run` 驱动，使用前必须修改。

关键字段：

| 字段 | 默认 / demo | 说明 |
|---|---|---|
| `mode` | `demo` | `demo` 强制 loopback 与演练来源头；`production` 禁止来源头 |
| `gateway.host` / `port` | `127.0.0.1:8080` | 受保护入口；生产可放 `0.0.0.0` 但须谨慎并放在 TLS 终止之后 |
| `gateway.upstream` | `null` | 为配置 URL 时作为受保护反向代理上游；否则服务 `demo_site/` |
| `gateway.trust_client_ip_header` | `true`（仅 demo） | 只在来源是回环且 demo 时接受 `X-Citadel-Client-IP` |
| `control.host` / `port` | `127.0.0.1:8787` | 控制台，强制 loopback；远程请用 SSH 隧道 |
| `protection.ban_threshold` | `80` | 自动封禁风险分阈值 |
| `protection.ban_minutes` / `max_ban_minutes` | `30` / `1440` | 基础时长 / 上限 |
| `protection.rate_capacity` / `rate_refill_per_second` | `12` / `0.25` | 令牌桶容量 / 每秒回补 |
| `protection.honeypot_paths` | demo 8 条 | 诱饵路径，**生产必须自定义**，不要使用真实后台路径 |
| `protection.allowlist` | `[]` | CIDR 白名单：永不被自动封禁，来自它的请求直接放行 |
| `integrity.watch_paths` | `["demo_site"]`（demo） | 完整性监控路径；相对于配置文件 |
| `integrity.interval_seconds` | `30` | 巡检周期 |
| `feeds.manifest` | 本地清单路径或 HTTPS URL | 情报清单位置 |
| `feeds.public_key` | 公钥文件 | Ed25519 公钥，缺少则不会自动同步 |
| `feeds.sync_seconds` | `300` | 自动更新周期 |
| `beacon.webhook_url` | `null` | 可选 JSON Webhook 地址；只接收 events 摘要 |
| `enforcement.mode` | `dry_run` | `dry_run` 或可选的 `pf` |
| `retention_days` | `14` | 事件保留天数 |

### 生产部署前清单

- 用全新 Ed25519 密钥，把 `feeds.manifest` 换成可信 HTTPS 源，替换所有演示数据；
- `mode` 设为 `production`，删除 `trust_client_ip_header` 或设为 false；
- 网关不要直接暴露裸 HTTP；放到可信 TLS 终止之后，并正确接入真实客户端 IP；
- 配置 `beacon.webhook_url`、自定义诱饵路径（仅对应用确实不存在的路径）和完整性监控目录；
- 修改默认端口与访问范围；控制台只通过 SSH 隧道访问；
- 不要把 `.citadel-data`、流量证据或私钥放到 Web 根目录或公开仓库；
- 先 `dry_run` 观察误报，再考虑手动启用 PF；
- 本 MVP 不适合作为唯一防线，也不适合未经验证的公开高流量站点。

## 命令行

所有命令默认读取 `config.demo.json`，用 `--config` 切换生产配置：

```bash
.venv/bin/python -m citadel status
.venv/bin/python -m citadel status --json
.venv/bin/python -m citadel doctor
.venv/bin/python -m citadel sync
.venv/bin/python -m citadel events --limit 20
.venv/bin/python -m citadel events --severity high
.venv/bin/python -m citadel ban 203.0.113.120 --minutes 60 --reason "管理员研判"
.venv/bin/python -m citadel unban 203.0.113.120
.venv/bin/python -m citadel integrity check
.venv/bin/python -m citadel integrity status
.venv/bin/python -m citadel evidence 203.0.113.69 --out evidence.json
.venv/bin/python -m citadel simulate honeypot   # 需要 serve 同时在运行
.venv/bin/python -m citadel enforcement-check
.venv/bin/python -m citadel login-url
.venv/bin/python -m citadel login-url --rotate   # 旧会话失效
```

`ban` 同样经过安全护栏：`ban 127.0.0.1` 或私网地址会被拒绝。`integrity init` 会重建基线，仅在确认当前文件可信时使用。

## 使用 VS Code 开发

验证环境为官方 Visual Studio Code 1.151.1（arm64）：

```
/Applications/Visual Studio Code.app
```

在 VS Code 中打开项目根目录即可。`.vscode/` 里包含：

- `settings.json`：指向 `.venv/bin/python`，启用 Pytest 与基础类型检查；
- `tasks.json`：
  - 「城防：运行全部测试」
  - 「城防：启动本地演练」
  - 「城防：同步并验签情报」
  - 「城防：查看运行态势」
  - 「城防：运行完整性巡检」
- `launch.json`：
  - 「城防：调试演示服务」（F5 直接启动 `python -m citadel serve`）
  - 「城防：调试当前测试文件」
- `extensions.json`：推荐 Python / Pylance / debugpy / Ruff / Even Better TOML / Cline / Error Lens / GitLens 扩展。

推荐并已验证的 VS Code 插件：

| 插件 | 扩展 ID | 用途 |
|---|---|---|
| Python | `ms-python.python` | Python 语言支持、测试、调试入口 |
| Pylance | `ms-python.vscode-pylance` | 类型检查与智能补全 |
| debugpy | `ms-python.debugpy` | F5 调试适配器 |
| Python Environments | `ms-python.vscode-python-envs` | 解释器与环境管理 |
| Ruff | `charliermarsh.ruff` | 极快的 lint / format |
| Even Better TOML | `tamasfe.even-better-toml` | `pyproject.toml` 编辑与校验 |
| Cline | `saoudrizwan.claude-dev` | 主流开源 AI 编程代理（Vibe Coding，可接 BYOK/本地模型） |
| Error Lens | `usernamehw.errorlens` | 在行内直接显示诊断 |
| GitLens | `eamodio.gitlens` | Git 历史、责任与对比 |

> “Vibe Coding” 不是唯一的标准插件名。本项目选用扩展市场里已验证、安装量 600 万+ 的 **Cline** 作为 AI 编程代理，而没有安装安装量仅两千的同名 `VibeCoding` 小众扩展。首次打开 Cline 需要你自行选择并登录模型提供方（OpenAI/Anthropic/OpenRouter/本地 Ollama 等），插件本身不包含通用免费模型额度。

若 VS Code 顶部显示 **Restricted Mode** / 受限模式，请先确认代码来源可信，再点击横幅或状态栏里的信任入口信任本项目文件夹；否则工作区任务、Python 解释器、调试器与 AI 代理都会被工作区信任限制。只应信任你确认过的项目文件夹。

终端里也可以使用：

```bash
./scripts/test.sh
.venv/bin/python -m citadel serve
```

VS Code 里的操作：

1. `Cmd+Shift+P` → **Tasks: Run Task** → 「城防：运行全部测试」；
2. `Cmd+Shift+P` → **Tasks: Run Task** → 「城防：启动本地演练」；
3. 或直接 F5 选择「城防：调试演示服务」。如果后台任务已占用端口，先停掉那个任务。

## 发布新版本

先把本版已确认的功能改动正常提交到 `main`（`git add -A && git commit`），再用发布入口：**先测试，再提交版本、打标签并推送到 GitHub**。

```bash
./scripts/release.sh patch "修复了某个问题"
./scripts/release.sh minor "新增某个功能"
./scripts/release.sh 1.0.0 "发布首个稳定版"
```

脚本会依次：从 `citadel/__init__.py` / `pyproject.toml` 更新语义化版本号 → 跑完整测试 → `git commit` → 创建 annotated tag → 原子地推送 `main` 与 tag 到 `origin`。测试失败时不会提交或推送。`--dry-run` 只检查并打印计划。详见 [docs/RELEASING.md](docs/RELEASING.md)。脚本会检查工作区是否干净，避免把未确认的临时改动带入发布。

## 测试

```bash
./scripts/test.sh
# 或
.venv/bin/python -m pytest -q
```

当前共 **61 个测试**，覆盖：

- 规则匹配、URL 编码绕过、自定义规则非法/误杀拒绝；
- 令牌桶、风险窗口、白名单/保留地址护栏；
- WAF 拦截 → 风险累计 → 自动封禁 → 再访问 403；
- 诱饵响应、限流、封禁到期与重复违规升级；
- 真实 HTTP 网关 + 控制台的鉴权、封禁/解封、模拟演练；
- 签名情报改包/伪造/回滚拒绝、合法更新生效、人工解封不被同条情报覆盖；
- 完整性基线、新增/修改/删除、重复告警去重；
- Webhook 批量推送、高危级别过滤与冷却窗口；
- PF 驱动的安全过滤与失败处理（伪造 runner，不修改本机系统）。

另有一个可选的浏览器界面冒烟脚本（需要先启动 demo、Node 22+ 和本机 Chrome/Chromium）：

```bash
node scripts/ui_smoke.mjs
```

它会逐页打开控制台、检查六个视图与 18 条规则、确认没有浏览器异常并输出 `UI_CHECK_OK`，同时把临时截图写到 `.cache/ui-smoke/`。它会在演练场点击一次瓮城诱饵，因此也会改变 demo 状态。Chrome 不在默认路径时用 `CITADEL_CHROME=/path/to/chrome` 指定。

## 目录结构

```
citadel/
├── citadel/               # Python package
│   ├── static/            # Dashboard HTML/CSS/JS（无外部 CDN）
│   ├── engine.py          # per-request defense pipeline
│   ├── rules.py           # WAF rules & validation
│   ├── feeds.py           # signed feed fetch/verify
│   ├── service.py         # application service, feed apply, overview
│   ├── gateway.py         # edge HTTP gateway / optional upstream proxy
│   ├── control.py         # loopback-only admin API
│   ├── integrity.py       # inner-wall SHA-256 baseline
│   ├── beacon.py          # webhook notifier
│   ├── enforcement.py     # dry-run / optional macOS PF
│   └── simulator.py       # local-only drills
├── feeds/                 # signed demo feed (public + clearly-labelled demo private key)
├── demo_site/             # protected site; watched by inner wall
├── tests/                 # 61 pytest tests
├── scripts/               # demo/test/sign/generate keys
├── ops/macos/             # optional PF anchor + operator notes
├── docs/ARCHITECTURE.md   # sequence, trust boundaries, data model
├── docs/screenshots/      # actual dashboard screenshots
├── .vscode/               # tasks, launch, settings
├── config.demo.json
├── config.example.json
└── pyproject.toml
```

## 已知限制

- 单进程 HTTP/1.0 网关，不支持 WebSocket、HTTP/2 与流式响应；
- 风险滑动窗口与令牌桶在内存中，进程重启归零；持久封禁仍生效；
- 没有 HTTPS 终端、没有多租户、没有集群；
- 不实现对外攻击性报复（这是明确的不做项）；
- PF 驱动未在当前机器实际启用或 root 联调；
- 这是可运行的本地 MVP，不是经过认证的生产安全产品。
