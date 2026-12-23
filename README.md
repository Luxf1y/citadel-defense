# Citadel Security Operations

**可部署的主动防御网关与安全运营控制台。**
支持单机运行，也支持**一个中心控制台 + 多台边缘节点**：每台节点在本地拦截流量，中心统一看节点、告警、封禁与策略。

[![Python](https://img.shields.io/badge/Python-3.9%2B-2563eb)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-73%20passed-2563eb)](tests/)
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
- 中心控制台与多节点 Agent：节点注册/心跳、事件汇总、节点告警与统一策略下发；
- Prometheus 指标、健康检查、容器和 systemd 部署产物。

**安全边界仍然不变：不会对外扫描、攻击或发送任何“反击”流量。** 这里的主动防御是本地、可逆、可审计的入口防护和运营响应。

## v0.3 更新重点：中心控制台 + 多台节点

| 方向 | 更新 |
|---|---|
| 运行角色 | `fleet.role`: `standalone`（单机）/ `center`（中心，不直接代理业务流量）/ `node`（本地网关 + NodeAgent） |
| 节点管理 | 新“节点管理”视图；入网、心跳/在线状态、版本、主机、节点本地态势、节点告警、吊销 |
| 汇总 | 节点批量上报事件；中心以 `node_id` 存储并生成告警，告警/日志支持按节点过滤；事件重传幂等 |
| 统一策略 | 中心下发封禁、白名单与 WAF 规则包；节点持久化最后策略，离线继续执行，恢复后续传事件 |
| 接入凭据 | 共享入网令牌生成一次性节点身份；节点令牌只存哈希、只允许 `/api/node/*`，可立即吊销 |
| 运维 | 新 CLI `node-enrollment-token` / `nodes`，新中心/节点配置模板，节点指标与中心总览节点状态 |
| 文档 | [多节点指南](docs/FLEET.md) · [开发功能手册](docs/DEVELOPER_MANUAL.md) · [部署指南](docs/DEPLOYMENT.md) · [运营手册](docs/OPERATIONS.md) · [HTTP API](docs/API.md) |

> v0.2 的告警处置队列、API 令牌 RBAC、外部事件接入、白名单、签名情报、指标和容器/systemd 部署仍然保留。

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

## 多节点模式

把同一份代码分别用两个配置运行：

```bash
# 1) 中心主机：控制台 + 调度器，不启动网关
cp config.center.example.json config.center.json
.venv/bin/python -m citadel serve --config config.center.json
.venv/bin/python -m citadel node-enrollment-token --config config.center.json

# 2) 每台边缘主机：配置 fleet.role=node 与 center_url
#    把上一步输出的入网令牌写入 enrollment_token_file
cp config.node.example.json config.node.json
.venv/bin/python -m citadel serve --config config.node.json
```

节点只向中心发起出站请求；中心不会主动连接节点。节点入网后自动心跳、上报本地事件，并在中心策略 revision 变化时拉取封禁、白名单和 WAF 规则包。中心“节点管理”页可以看在线状态、最近心跳、节点本地态势并吊销节点；告警与日志可以按节点筛选。

![中心控制台的节点管理视图](docs/screenshots/nodes.png)

完整流程、策略范围、离线行为和限制见 **[docs/FLEET.md](docs/FLEET.md)**。中心的节点/心跳/策略/事件 API 见 [docs/API.md](docs/API.md)。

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
8. **节点管理（center）**：查看多台节点的在线状态、本地态势与告警，吊销节点，复制接入步骤。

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
| `node`（节点令牌） | 只允许 `/api/node/*`：心跳、事件上报、策略拉取 |

中心使用独立的共享入网令牌来完成首次节点入网；节点随后获得自己的节点令牌。节点令牌不是控制台登录令牌，也不能调用普通控制台 API。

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
.venv/bin/python -m citadel nodes --config config.center.json
.venv/bin/python -m citadel node-enrollment-token --config config.center.json
.venv/bin/python -m citadel node-enrollment-token --config config.center.json --rotate
```

`ban` 同样经过安全护栏：回环、私网、链路本地等保留地址会被拒绝。

## 配置要点

完整示例：[config.example.json](config.example.json) · 生产模板：[deploy/config.production.example.json](deploy/config.production.example.json) · 容器示例：[config.docker.json](config.docker.json) · 中心/节点模板：[config.center.example.json](config.center.example.json)、[config.node.example.json](config.node.example.json)

- `mode`: `production` 使用真实策略与地址护栏；`demo` 允许本地演练与内置站点；
- `gateway.trusted_proxies`: 仅填写真实 TLS 代理的 IP/CIDR；只有可信对端送来的 `X-Forwarded-For` 会被解析（从右向左取第一个非可信地址）；
- `control.host`: 默认 `127.0.0.1`；`0.0.0.0` 需要 `mode=production` 且 `control.allow_remote=true`，并自行保证网络边界/端口映射；
- `feeds`: 生产用自己的 `manifest` HTTPS 地址与 Ed25519 公钥；没有可靠情报源就 `enabled=false`；
- `integrity.watch_paths`: 要监控的应用/配置目录，默认不会自动回滚；
- `enforcement.mode`: 默认 `dry_run` 只做网关层封禁；macOS PF 是可选驱动，需手工安装并 root 启用；
- 配置文件支持 `${ENV_VAR}` / `${ENV_VAR:-default}` 环境变量替换；
- 事件保留由 `retention_days` 控制（默认 30 天，demo 14 天）。
- `fleet.role`: `standalone` / `center` / `node`。节点需要 `fleet.center_url` 与 `fleet.enrollment_token` 或 `fleet.enrollment_token_file`；生产用 HTTPS 并保持 `verify_tls=true`。中心策略目前覆盖封禁/白名单/WAF 规则包；限流阈值、诱饵路径、完整性路径等本地运行设置仍由每个节点配置决定。

## 安全边界与当前边界

**会做的**：WAF、按来源限流、诱饵路径响应、自动/手动/情报封禁、签名规则更新、完整性告警、告警队列与证据导出；所有动作都有审计事件。

**不会做的**：不扫描外部目标，不发起任何对外攻击或“反击”流量，不自动执行下载的代码，不自动回滚文件，不自动改写主机防火墙主配置。

**当前明确尚未包含**（不把它称为已完成“商业级”）：

- 人员账号、SSO/OIDC、MFA、双人审批、多租户隔离；
- 中心控制面目前为单节点 SQLite，尚无 PostgreSQL / 多副本高可用；
- 节点分组/灰度策略、远程升级/重启、节点重命名或删除 UI；
- Linux 主机级防火墙驱动（nftables/iptables）；
- 外部安全认证/渗透测试——本仓库不声称 SOC 2、ISO 27001 或等保合规。

目前它是一个**可部署的单机或单中心多节点生产化安全运营基线**，适合作为自托管、可审计的入口防护/告警层，并应由组织按 [SECURITY.md](SECURITY.md) 完成威胁建模、基线加固和变更流程后再用于生产。

## 测试与开发

```bash
./scripts/test.sh          # 73 个 pytest 测试
node --check citadel/static/app.js
node scripts/ui_smoke.mjs  # 启动 demo 后运行；输出 UI_CHECK_OK 并写入 .cache/ui-smoke/
CITADEL_DATA_DIR=.citadel-data ./scripts/backup.sh  # 运行时 SQLite 在线备份
```

当前测试覆盖：WAF 规则/编码绕过/自定义规则校验、风险窗口/白名单/保留地址护栏、自动封禁与重复升级、诱饵/限流/封禁到期、网关+控制台 HTTP 鉴权、签名情报篡改/回滚拒绝、完整性基线、Webhook 冷却、PF 驱动安全过滤、告警归并/处置、RBAC 与令牌吊销、事件接入、持久化白名单、指标、可信代理头，以及节点入网、心跳、中心策略下发/解封、节点事件汇总与幂等、节点过滤、吊销。

UI 冒烟脚本可指定其他控制台地址/令牌文件：

```bash
CITADEL_CONTROL_URL=http://127.0.0.1:8787 \
CITADEL_TOKEN_FILE=.citadel-data/admin_token \
node scripts/ui_smoke.mjs
```

要求 Node 22+ 和本机 Chrome/Chromium（不在默认路径用 `CITADEL_CHROME`）。脚本会在 demo 模式点击一次正常测试信号，因此会改变 demo 状态。

开发/架构细节：

- [docs/DEVELOPER_MANUAL.md](docs/DEVELOPER_MANUAL.md) — **开发功能手册**：运行角色、功能索引、数据模型、节点协议、如何扩展 API/规则/UI/配置；
- [docs/FLEET.md](docs/FLEET.md) — 中心 + 多节点部署、策略语义、离线与限制；
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 请求流水线、情报格式、数据模型与安全模型；
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — 容器、systemd、反向代理、备份恢复；
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — 值班/告警/封禁/接入运营手册；
- [docs/RELEASING.md](docs/RELEASING.md) — 版本测试、tag 与原子推送流程；
- [ops/macos/README.md](ops/macos/README.md) — 可选 macOS PF 驱动；
- `.vscode/` 提供 Python/Pytest 任务、调试配置与推荐扩展。
