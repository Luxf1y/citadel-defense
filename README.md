# Citadel Security Operations

**可部署的本地主动防御网关与安全运营控制台。**
从边缘请求拦截，到告警研判、权限控制、监控指标和证据导出，都在一个可审计的工作区里完成。

[![Python](https://img.shields.io/badge/Python-3.9%2B-2563eb)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-70%20passed-2563eb)](tests/)
[![Repository](https://img.shields.io/badge/GitHub-citadel--defense-0f172a)](https://github.com/Luxf1y/citadel-defense)

![Citadel 安全总览](docs/screenshots/dashboard.png)

> 截图来自 demo 模式：内置站点、全本地演练流量。生产使用 `production` 配置、独立密钥和 HTTPS 反向代理，见 [部署指南](docs/DEPLOYMENT.md)。

## 这是什么

Citadel 把一层真实可用的 HTTP 安全网关和一个安全运营台放在一起：

- 边界层的封禁名单与声明式 WAF；
- 每来源令牌桶限流与诱饵路径检测；
- 自动风险评分、自动封禁、重复违规时长升级；
- 签名威胁情报与自动规则更新（Ed25519 + SHA-256 + 防回滚）；
- 文件完整性基线、篡改告警；
- 带确认/指派/备注的告警处置队列；
- 按角色划分的 API 令牌、事件接入 API；
- Prometheus 指标、健康检查、容器和 systemd 部署产物。

**安全边界仍然不变：不会对外扫描、攻击或发送任何“反击”流量。** 这里的主动防御是本地、可逆、可审计的入口防护和运营响应。

## v0.2 更新重点

| 方向 | 更新 |
|---|---|
| 视觉 | 全新白色主调 + 蓝色强调的安全运营台；左侧导航、KPI、真实 60 分钟请求/拦截趋势、组件状态、告警与活动流 |
| 处置 | 新增告警队列：`待处理 → 已确认 → 已解决`，支持负责人与备注，30 分钟内按类型 + IP 自动归并重复事件 |
| 接入 | 新增 `POST /api/ingest/events`，供 SIEM / EDR / 主机 Agent 推送事件；高危事件自动生成告警 |
| 权限 | 新增 `viewer` / `analyst` / `admin` / `ingest` 四种 API 令牌角色，哈希存储、仅创建时显示明文、可吊销 |
| 策略 | 控制台可持久化新增/移除 IP 或 CIDR 白名单；添加网段自动解除覆盖网段的 active ban |
| 可观测性 | `/metrics` Prometheus 指标、`/healthz` 与 `/readyz`、更清晰的运维状态 |
| 部署 | `Dockerfile`、`compose.yaml`、systemd 单元、Caddy 示例、生产配置模板、可信代理与 `X-Forwarded-For` 解析 |
| 文档 | [部署指南](docs/DEPLOYMENT.md) · [运营手册](docs/OPERATIONS.md) · [HTTP API](docs/API.md) · [安全策略](SECURITY.md) · [更新日志](CHANGELOG.md) |

## 快速开始（本地试用）

要求 Python 3.9+，`cryptography`。

```bash
git clone https://github.com/Luxf1y/citadel-defense.git
cd citadel-defense
./scripts/demo.sh
```

首次启动会创建 `.venv`（如需要）、建立 `demo_site/` 完整性基线、验证本地 demo 情报签名，并启动：

- 受保护网关：`http://127.0.0.1:8080`
- 安全运营控制台：`http://127.0.0.1:8787`

终端会打印带一次性 `#token=` 的本地登录链接。令牌位于 `.citadel-data/admin_token`，也可重印：

```bash
.venv/bin/python -m citadel login-url
```

端口被占用时：

```bash
./scripts/demo.sh --gateway-port 8081 --control-port 8788
```

### 本地演示怎么用

登录后在「接入与集成」底部找到 **本地测试信号**（仅 demo 模式可见）。浏览器或 CLI 都可触发内置的本机演练流量（目标永远是 `127.0.0.1`，来源是 RFC 5737 文档地址）：

```bash
.venv/bin/python -m citadel simulate sqli
.venv/bin/python -m citadel simulate honeypot
```

演练会生成真实的事件、告警、封禁与证据。打开「告警处置」确认或解决告警，在「流量日志」按 IP/关键词筛选，在「封禁名单」解封或导出证据。

> `feeds/demo_private.pem` 是**故意公开**的演示签名密钥，只用于离线 demo。生产必须生成自己的密钥对，见 [feeds/README.md](feeds/README.md)。

## 容器部署

要求 Docker Engine 24+ 与 `docker compose`。

```bash
docker compose up -d --build
docker compose ps
docker compose exec citadel cat /data/admin_token
```

`compose.yaml` 只把 8080/8787 映射到宿主机的 `127.0.0.1`。如需在远端管理，使用 SSH tunnel；控制台默认不是给公网直接访问的。

接入真实上游：

```bash
CITADEL_UPSTREAM=http://host.docker.internal:9000 docker compose up -d --build
```

Docker 示例使用内置站点/演示情报。正式上线前请按 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) 替换上游、TLS、可信代理、生产情报公钥与 `mode=production` 配置，并按 [SECURITY.md](SECURITY.md) 的检查清单逐项确认。

## 运营闭环

![告警处置](docs/screenshots/alerts.png)

1. **总览**：24 小时请求/拦截、活跃封禁、待处理告警、系统状态和 60 分钟趋势；
2. **告警处置**：打开告警抽屉，确认、指派负责人、写备注、解决；重复事件自动归并；
3. **流量日志**：按严重级别、请求/封禁/外部接入/系统分类和关键词筛选，查看规则 ID；
4. **封禁名单**：手动封禁、解封、查看来源与到期时间、下载脱敏证据 JSON；
5. **策略与白名单**：管理 IP/CIDR 白名单、查看签名情报与 WAF 规则、手动触发同步验签；
6. **主机完整性**：查看 SHA-256 基线与新增/修改/删除 diff，手动触发巡检；
7. **接入与集成**：创建最小权限 API 令牌、复制事件接入示例、查看健康与监控端点。

详细值班流程和常见问题见 [docs/OPERATIONS.md](docs/OPERATIONS.md)。

策略与白名单页（签名情报、WAF 规则与动态 CIDR 白名单）：

![策略与白名单](docs/screenshots/policies.png)

接入与集成页（最小权限 API 令牌、事件接入示例、监控端点）：

![接入与集成](docs/screenshots/integrations.png)

## 访问控制与接入

| 角色 | 能做什么 |
|---|---|
| `viewer` | 读取总览、事件、告警、策略、完整性、情报状态 |
| `analyst` | viewer + 告警处置、封禁/解封、完整性巡检、demo 演练 |
| `admin` | 全部 + 同步情报、白名单、API 令牌管理 |
| `ingest` | 只允许调用 `POST /api/ingest/events` |

在「接入与集成」创建 `ingest` 令牌，然后：

```bash
curl -sS -X POST "http://127.0.0.1:8787/api/ingest/events" \
  -H "Authorization: Bearer $CITADEL_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "edr-agent-01",
    "events": [{
      "type": "auth.failure",
      "severity": "high",
      "ip": "203.0.113.77",
      "message": "SSH brute force detected",
      "details": {"user": "root", "attempts": 20}
    }]
  }'
```

API 令牌只保存 SHA-256 哈希，明文仅返回一次；可随时吊销。完整端点、错误格式和权限矩阵见 [docs/API.md](docs/API.md)。

## 可观测性

```bash
curl -fsS http://127.0.0.1:8787/healthz
curl -fsS http://127.0.0.1:8787/readyz
curl -fsS http://127.0.0.1:8787/metrics
```

`/metrics` 暴露请求/拦截数、活跃封禁、风险来源、事件总量、告警状态、规则数、情报版本、完整性文件数和变更标记。示例 Prometheus 抓取：

```yaml
scrape_configs:
  - job_name: citadel
    static_configs:
      - targets: ["127.0.0.1:8787"]
```

`/metrics`、`/healthz`、`/readyz` 不需要认证，**只应暴露在内网/VPN**。

## 命令行

所有命令默认读取 `config.demo.json`；生产使用 `--config /etc/citadel/config.json`。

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
.venv/bin/python -m citadel evidence 203.0.113.120 --out evidence.json
.venv/bin/python -m citadel simulate honeypot
.venv/bin/python -m citadel enforcement-check
.venv/bin/python -m citadel login-url
.venv/bin/python -m citadel login-url --rotate   # 旧会话与旧 bootstrap token 失效
```

`ban` 同样经过安全护栏：回环、私网、链路本地等保留地址会被拒绝。

## 配置要点

完整示例：[config.example.json](config.example.json) · 生产模板：[deploy/config.production.example.json](deploy/config.production.example.json) · 容器示例：[config.docker.json](config.docker.json)

- `mode`: `production` 使用真实策略与地址护栏；`demo` 允许本地演练与内置站点；
- `gateway.trusted_proxies`: 仅填写真实 TLS 代理的 IP/CIDR；只有可信对端送来的 `X-Forwarded-For` 会被解析（从右向左取第一个非可信地址）；
- `control.host`: 默认 `127.0.0.1`；`0.0.0.0` 需要 `mode=production` 且 `control.allow_remote=true`，并自行保证网络边界/端口映射；
- `feeds`: 生产用自己的 `manifest` HTTPS 地址与 Ed25519 公钥；没有可靠情报源就 `enabled=false`；
- `integrity.watch_paths`: 要监控的应用/配置目录，默认不会自动回滚；
- `enforcement.mode`: 默认 `dry_run` 只做网关层封禁；macOS PF 是可选驱动，需手工安装并 root 启用；
- 配置文件支持 `${ENV_VAR}` / `${ENV_VAR:-default}` 环境变量替换；
- 事件保留由 `retention_days` 控制（默认 30 天，demo 14 天）。

## 安全边界与当前边界

**会做的**：WAF、按来源限流、诱饵路径响应、自动/手动/情报封禁、签名规则更新、完整性告警、告警队列与证据导出；所有动作都有审计事件。

**不会做的**：不扫描外部目标，不发起任何对外攻击或“反击”流量，不自动执行下载的代码，不自动回滚文件，不自动改写主机防火墙主配置。

**当前明确尚未包含**（不把它称为已完成“商业级”）：

- 人员账号、SSO/OIDC、MFA、双人审批、多租户隔离；
- PostgreSQL 或跨可用区多副本高可用；
- Linux 主机级防火墙驱动（nftables/iptables）；
- 外部安全认证/渗透测试——本仓库不声称 SOC 2、ISO 27001 或等保合规。

目前它是一个**可部署的单节点生产化安全运营基线**，适合作为自托管、可审计的入口防护/告警层，并应由组织按 [SECURITY.md](SECURITY.md) 完成威胁建模、基线加固和变更流程后再用于生产。

## 测试与开发

```bash
./scripts/test.sh          # 70 个 pytest 测试
node --check citadel/static/app.js
node scripts/ui_smoke.mjs  # 启动 demo 后运行；输出 UI_CHECK_OK 并写入 .cache/ui-smoke/
CITADEL_DATA_DIR=.citadel-data ./scripts/backup.sh  # 运行时 SQLite 在线备份
```

当前测试覆盖：WAF 规则/编码绕过/自定义规则校验、风险窗口/白名单/保留地址护栏、自动封禁与重复升级、诱饵/限流/封禁到期、网关+控制台 HTTP 鉴权、签名情报篡改/回滚拒绝、完整性基线、Webhook 冷却、PF 驱动安全过滤，以及新增的告警归并/处置、RBAC 与令牌吊销、事件接入、持久化白名单、指标、可信代理头。

UI 冒烟脚本可指定其他控制台地址/令牌文件：

```bash
CITADEL_CONTROL_URL=http://127.0.0.1:8787 \
CITADEL_TOKEN_FILE=.citadel-data/admin_token \
node scripts/ui_smoke.mjs
```

要求 Node 22+ 和本机 Chrome/Chromium（不在默认路径用 `CITADEL_CHROME`）。脚本会在 demo 模式点击一次正常测试信号，因此会改变 demo 状态。

开发/架构细节：

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 请求流水线、情报格式、数据模型与安全模型；
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — 容器、systemd、反向代理、备份恢复；
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — 值班/告警/封禁/接入运营手册；
- [docs/RELEASING.md](docs/RELEASING.md) — 版本测试、tag 与原子推送流程；
- [ops/macos/README.md](ops/macos/README.md) — 可选 macOS PF 驱动；
- `.vscode/` 提供 Python/Pytest 任务、调试配置与推荐扩展。
