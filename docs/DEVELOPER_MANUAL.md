# Citadel 开发功能手册

本手册面向继续开发、部署和验收 Citadel 的工程师。它说明**已有功能在哪、数据怎么流、怎样扩展现有功能、怎样测试与发布**。面向值班人员的操作流程见 [OPERATIONS.md](OPERATIONS.md)，环境部署见 [DEPLOYMENT.md](DEPLOYMENT.md)，中心/节点指南见 [FLEET.md](FLEET.md)，HTTP 接口见 [API.md](API.md)。

当前版本：v0.3.0。

## 1. 快速上手

```bash
git clone https://github.com/Luxf1y/citadel-defense.git
cd citadel-defense
./scripts/demo.sh              # 本地 standalone 演练
./scripts/test.sh              # 73 个 pytest
node scripts/ui_smoke.mjs      # 需 demo 正在运行 + Node 22+ + Chrome
```

- Python：3.9+；运行时唯一第三方依赖是 `cryptography`（Ed25519 签名验证）。
- Web 控制台无构建步骤：`citadel/static/{index.html,app.js,style.css}`，原生 JS + CSS。
- 默认配置：`config.demo.json`；生产模板：`config.example.json`；容器：`config.docker.json`。
- 中心与节点配置：`config.center.example.json`、`config.node.example.json`。

## 2. 运行角色

`config.fleet.role` 决定 `python -m citadel serve` 的进程拓扑：

| role | 启动 | 说明 |
|---|---|---|
| `standalone` | gateway + control + scheduler | 默认，单机完整系统 |
| `center` | control + scheduler（**不启动 gateway**） | 注册节点、汇聚事件/告警、分发策略 |
| `node` | gateway + control + scheduler + `NodeAgent` | 本地执行策略，向中心上报并拉取中心策略 |

入口：`citadel/cli.py::cmd_serve` → `citadel/server.py::run_until_interrupted` → `Runtime.start()`。

```mermaid
flowchart LR
  subgraph Center[center]
    HC[ControlServer] --> SVC[Citadel service]
    SVC --> DB[(SQLite)]
    SC[Scheduler] --> SVC
  end
  subgraph Node[node]
    GW[GatewayServer] --> EN[DefenseEngine]
    EN --> NDB[(local SQLite)]
    NC[ControlServer] --> NSVC[Citadel service]
    NA[NodeAgent] -->|HTTPS: enroll / heartbeat / events / policy| HC
  end
```

`Runtime.start()` 顺序：`service.initialize()` →（非 center）启动网关 → 启动控制台 → 启动调度器 →（node）启动 NodeAgent。
`Runtime.stop()` 逆序，先停止 NodeAgent 与调度器，再关闭服务器和数据库。

线程模型：

- `GatewayServer`/`ControlServer`：`ThreadingHTTPServer`，每个连接一个线程；
- `Scheduler`：单守护线程，轮询情报/完整性/封禁同步/Webhook/清理；
- `NodeAgent`：单守护线程，按 `fleet.sync_seconds` 轮询中心；
- SQLite 访问由 `Store._lock` 串行化，WAL 模式。

## 3. 文件地图

| 文件 | 职责 |
|---|---|
| `citadel/config.py` | dataclass 配置、校验、`${ENV}` 展开、fleet 配置 |
| `citadel/service.py` | 应用服务：总览、封禁、白名单、告警、令牌、接入、情报、fleet 策略/节点 |
| `citadel/store.py` | SQLite schema/migration 与查询；新增 fleet 表与字段 |
| `citadel/control.py` | `/api/*` 路由、令牌认证、RBAC、节点入网/心跳/策略/事件 endpoints |
| `citadel/fleet.py` | `NodeAgent`：注册、心跳、批量事件上传、策略拉取、状态/错误 |
| `citadel/gateway.py` | 网关 HTTP 服务、上游代理、可信代理、404/诱饵/响应头 |
| `citadel/engine.py` | 逐请求防御决策（封禁 → 白名单 → 限流 → 诱饵 → WAF → 风险） |
| `citadel/policy.py` | 地址护栏、风险滑窗、令牌桶 |
| `citadel/rules.py` | 核心 WAF 规则、custom rule pack 校验、良性样本自测 |
| `citadel/feeds.py` | Ed25519 签名清单、SHA-256、版本防回滚、feed 拉取 |
| `citadel/integrity.py` | SHA-256 文件基线、新增/修改/删除检测 |
| `citadel/beacon.py` | Webhook 高危事件投递、冷却与重试 |
| `citadel/scheduler.py` | 周期任务调度 |
| `citadel/enforcement.py` | dry-run 网关层封禁 / 可选 macOS PF 驱动 |
| `citadel/simulator.py` | demo 本地演练流量（仅 `127.0.0.1`） |
| `citadel/static/` | 白色/蓝色控制台（HTML/CSS/JS，无第三方前端库） |
| `scripts/ui_smoke.mjs` | 无头 Chrome CDP：登录、遍历所有视图、截图、断言 |
| `scripts/release.sh` | 测试 → bump 版本 → commit → tag → 原子 push |
| `tests/` | pytest 测试；`tests/test_fleet.py` 覆盖中心/节点链路 |

## 4. 核心功能索引

### 4.1 网关请求决策

`citadel/gateway.py::GatewayHandler._handle()` → `DefenseEngine.evaluate(RequestView)`（`citadel/engine.py`）。

顺序：规范化 IP → 白名单放行 → 活跃封禁 403 → token bucket 429 → 诱饵 200 伪响应 → WAF 403 → 允许/代理上游。
每一步都写 `events`（`request.allowed`、`request.blocked`、`request.throttled`、`request.deceived`，以及 `ban.auto` 等）。`request.blocked`/`request.deceived` 高危会自动进入告警归并（见 4.3）。

主要配置：`protection.*`、`gateway.trusted_proxies`、`gateway.max_body_bytes`。
测试：`tests/test_engine.py`、`tests/test_gateway_control.py`。

### 4.2 封禁、白名单与安全护栏

- `Citadel.ban_ip()` / `unban_ip()`（`service.py`）→ `Store.put_ban()` / `revoke_ban()`；`BanPolicy.check()` 拒绝回环/私网/链路本地/组播等（demo 模式额外允许 RFC 5737/3849 文档地址）。
- `Citadel.add_allowlist()` / `remove_allowlist()`：中心/单机控制台白名单，落 `allowlist_entries`；添加时自动撤销网段内 active ban。
- 节点会应用中心下发的白名单；`_center_allowlist` 与本地 config/动态白名单合并到 `BanPolicy.allowlist`。
- 所有写操作都调 `_bump_fleet_policy()`（见 §5），中心据此触发节点在下一次心跳拉取新策略。

### 4.3 告警队列

`Store.add_event()` 在事件写入同一事务里调用 `_upsert_alert_from_event()`：

- 触发条件：`severity` 为 `high`/`critical`，且类型在 `ALERTABLE_TYPES`（`ban.auto`、`request.blocked`、`request.deceived`、`integrity.changed`、`feed.rejected`、`system.enforcement_error`、`beacon.failed`、`upstream.error`）或以 `ingest.` 开头；
- 归并：30 分钟窗口内相同 `fingerprint` 且状态 `open`/`acknowledged` 的一条告警更新 `occurrences`、`last_seen`、`title`、`event_id`、较高 severity；否则新建；
- `fingerprint` 普通事件为 `type|ip`；带节点事件为 `node:<node_id>|type|ip`，不同节点不会合并；
- 告警状态 `open → acknowledged → resolved`，`Citadel.update_alert()` 写 `assignee`、`note` 与 `alert.updated` 事件；`GET /api/alerts?node_id=...` 可过滤。

新增告警类型时：把类型加入 `Store.ALERTABLE_TYPES`（或实现 `_should_alert` 规则），确认 `_upsert_alert_from_event` 能处理其 severity，在前端 `EVENT_LABEL` 增加显示标签，并补测试。

### 4.4 访问控制

- bootstrap token：`data_dir/admin_token`，`admin` 角色；`Citadel.authenticate_token()` 用常量时间比较；
- API token：`api_tokens` 表只存 SHA-256；角色 `viewer` / `analyst` / `admin` / `ingest`；`POST /api/tokens` 返回一次明文；
- 节点 token：`nodes.token_hash` 存 SHA-256；`authenticate_node_token()` 只给 `node` 角色；
- `ControlHandler._route()` 先认证；`GET /api/auth/me` 返回 principal+permissions；`role=node` 只允许 `/api/node/*`，其他角色走 `_route_get`/`_route_post` 的 RBAC 检查。
- 新增普通 endpoint：在 `_route_get` 或 `_route_post` 加分支并做角色判断；新增节点 endpoint：在 `_route_node` 加分支。权限矩阵见 `docs/API.md`。

### 4.5 情报与 WAF 规则

- `scripts/sign_feed.py` 签名 `feeds/manifest.json`：规范 JSON 去掉 signature → Ed25519 签名；文件 SHA-256。
- `Citadel.sync_feed()`：验签、防回滚、逐文件哈希、规则包校验 + 良性自测、单事务应用（封禁、`custom_rule_pack`、feed history、规则快照、事件）。
- 规则：`RuleSet.from_custom_pack(pack)` = 内置 `builtin_rules()` + `validate_custom_pack(pack)`；自定义规则 id 不可占用 `core.*`，且不得命中内置良性样本。
- 情报应用、中心手动封禁、中心白名单变更与 center rule pack 的变化会 bump 策略 revision；节点从中心快照收 `rule_pack`，校验后用 `RuleSet` 应用。

### 4.6 完整性、Webhook、封禁驱动

- `IntegrityMonitor.ensure_baseline()` / `check()`：扫描 `integrity.watch_paths` → 基线 JSON → 新增/修改/删除 → 相同 change signature 去重 → `integrity.changed`；
- `BeaconNotifier.poll_once()`：轮询高危事件，按 cooldown 批量投递 webhook，失败写 `beacon.failed`；
- `make_enforcer()`：`dry_run` 网关层；`pf` 只维护 `com.apple/anchors` 以外的独立表，不重写系统 pf.conf。生产默认 dry_run。

### 4.7 中心 / 节点（v0.3 核心）

| 操作 | 服务/存储 | 行为 |
|---|---|---|
| 中心初始化 | `Citadel.ensure_enrollment_token()` | 生成 `data_dir/node_enrollment_token`（600） |
| 节点入网 | `POST /api/node/enroll` → `register_node()` → `nodes` 表 | 验证共享入网令牌，创建 node_id、一次性 node_token（只存哈希） |
| 心跳 | `POST /api/node/heartbeat` → `record_node_heartbeat()` → `touch_node()` | 更新 last_seen/summary，返回 `policy_revision` |
| 策略读取 | `GET /api/node/policy?known_revision=N` → `fleet_policy_snapshot()` | 同 revision 返回 `changed:false`；变化返回 bans/allowlist/rule_pack |
| 策略应用 | `Citadel.apply_center_policy()` | 校验 revision/规则包，落地 center 封禁、白名单与规则；持久化 `fleet_center_policy`；sync enforcement |
| 事件上报 | `POST /api/node/events` → `ingest_node_events()` → `Store.receive_node_events()` | 以每节点 `last_event_id` 水位幂等写入 `events`，生成带 node_id 告警 |
| 节点列表 | `GET /api/nodes` → `Citadel.list_nodes()` | 根据 last_seen 与 heartbeat 计算 online/offline/pending/revoked |
| 吊销 | `POST /api/nodes/revoke` → `revoke_node()` | 置 revoked_at；节点令牌立即 401 |
| 节点 Agent | `citadel/fleet.py::NodeAgent.tick()` | enroll/heartbeat/policy/upload 顺序执行，失败设置 fleet 状态并写 medium 事件 |

节点 Agent 失败状态：`disconnected`（网络/5xx）、`unauthorized`（401）、`policy_error`（恢复/应用失败）。`fleet.sync_error` 是 medium，不会自动生成告警队列项；防止中心不可达时刷爆告警。离线节点继续用最后持久化策略。

更多部署/权限/限制见 [FLEET.md](FLEET.md)。

## 5. 策略 revision 与下发语义

- `meta.fleet_policy_revision` 是中心全局策略计数器，`_bump_fleet_policy()` 自增；
- 调用点：`ban_ip`、`unban_ip`、`add_allowlist`、`remove_allowlist`、`sync_feed` 成功应用、中心 feed 规则包更新；
- 节点应用快照用 `meta.fleet_center_policy` 持久化；
- `Store.apply_center_bans()` 只增/改/删 `source='center'` 的活跃封禁；节点本地 `manual`/`auto` 封禁保留不动；
- 中心快照中的 `rule_pack` 是中心 `meta.custom_rule_pack`；中心无自定义规则时节点用 builtin；
- 典型测试：`tests/test_fleet.py::test_enroll_heartbeat_policy_events_and_revoke`（中心 ban/allowlist/rule pack → 节点；中心 unban → 节点失效；节点事件 → 中心 alerts；重复批次 accepted=0；节点 token 不能读普通 API；吊销后 401）。

新增中心策略字段时，需同步修改：`fleet_policy_snapshot()` → `apply_center_policy()` → 节点本地应用/持久化 → 文档与测试。

## 6. 数据库与 meta

SQLite 表（`citadel/store.py::SCHEMA`）：

- `events(id, ts, layer, type, severity, ip, action, message, details, node_id, node_event_id)`；
- `alerts(... node_id, fingerprint ...)`：`fingerprint` 对节点事件带 node 前缀；
- `bans(ip PK, reason, source, issued_at, expires_at, revoked_at, revoked_reason)`；source 含 `manual/auto/threat_feed/center`；
- `allowlist_entries(network PK, note, created_at)`；
- `api_tokens(... token_hash, role, revoked_at ...)`；
- `nodes(... node_id PK, name UNIQUE, token_hash UNIQUE, last_event_id, last_summary, heartbeat_seconds, revoked_at ...)`；
- `feed_history`、`meta`。

迁移：`Store._migrate()` 对既有库做 additive `ALTER TABLE`（events 的 `node_id`、`node_event_id`，alerts 的 `node_id`）并创建索引；新库在 `SCHEMA` 中直接带这些列。任何新列都要兼容旧库（不要 drop/rebuild）。测试：现有 70 项 + `tests/test_fleet.py` 共 73 项通过。

常用 meta：

| key | 用途 |
|---|---|
| `fleet_policy_revision` | 中心策略版本 |
| `fleet_center_policy` | 节点最后成功应用的中心快照 |
| `fleet_node_event_cursor` | 节点已上传到的本地 event id |
| `custom_rule_pack` / `feed_version` / `feed_meta` | 情报规则与版本 |
| `integrity_status` | 最近完整性状态 |

数据目录文件：`citadel.db`、`admin_token`、`node_enrollment_token`（center）、`node_credentials.json`（node）、`integrity_baseline.json`；全部应 600/700 权限。

## 7. 开发常见任务

### 7.1 新增一个 API endpoint

1. 在 `Citadel` 写业务方法并返回 dict；不要在 handler 里直接操作数据库；
2. 普通读：`ControlHandler._route_get` 按权限分支；写：`_route_post` 加 role 检查；节点 agent：`_route_node`；
3. 在 `docs/API.md` 写请求/响应/权限；在 `tests/` 用 `_call(center_port, ...)` 加集成测试；
4. 若是列表/过滤，前端 `doRefresh()` 增 `paths` 并按索引写入 `state`，补 `render*`（用 `esc()`）。

### 7.2 扩展节点心跳 summary

发送端：`Citadel.node_heartbeat_summary()` → `NodeAgent.tick()` 心跳 body。
接收端：`record_node_heartbeat()` → `Store.touch_node()` 的 `last_summary` JSON → `list_nodes()`。
前端：`renderNodes()` 读 `node.last_summary`。对 summary 大小限制 32 KB（中心返回 400）。新增字段要测试 old summary 缺失时的 UI fallback。

### 7.3 扩展节点策略

改 §5 列出的 4 个位置；任何策略语义变化必须 bump revision。节点候选端 `apply_center_policy()` 必须验证，不要把中心返回当作可信代码；规则包用 `RuleSet.from_custom_pack` + `validate_sample_expectations`。

### 7.4 添加 WAF 规则

- 内置规则：`citadel/rules.py::BUILTIN_RULE_DICTS`，id 以 `core.` 开头；
- 签名情报规则：修改 `feeds/waf_rules.json`（schema 1，id `ext.*`），然后用 `scripts/sign_feed.py` 重新签名 manifest，提升 `version`；
- 规则必须通过良性样本自测，score 1–100，severity 合法，id 唯一；
- 测试 `tests/test_rules.py`，更新 feed 的 `manifest_sha256`/history 断言（如有）。

### 7.5 新增配置项

1. 加 dataclass 字段（需要默认值，保持旧配置兼容）；
2. `Config.from_mapping()` 解析并校验；路径相对 `root` 要 .resolve；不要接受无界值；
3. 更新示例配置与 `docs/`；
4. 至少一个 `Config.from_mapping` 正/负测试。

### 7.6 增加 UI 视图

1. `citadel/static/index.html` 加 `<section class="view" data-view-panel="x" hidden>`、`button.nav-item[data-view="x"]`；
2. `app.js::VIEW_META` 加标题；`switchView()` 自动处理 panel/nav；`renderAll()` 调 `renderX()`；
3. 样式加到 `style.css` 使用 `--ink/--blue/--border` 变量；不要引入内联脚本（CSP `script-src 'self'`）；
4. 任何服务端字符串在 `innerHTML` 前必须 `esc()`；优先 `textContent`；新增的隐藏控件要按 role 控制（`.admin-only`/`.operator-only`）；
5. 更新 `scripts/ui_smoke.mjs` 的 `views` 列表和断言，重新截图。

## 8. 测试与验证

```bash
./scripts/test.sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -q -p no:cacheprovider
node --check citadel/static/app.js
node --check scripts/ui_smoke.mjs

# 启动平台后（默认 standalone 8787）
node scripts/ui_smoke.mjs
# 多节点中心：指定中心地址/令牌文件
CITADEL_CONTROL_URL=http://127.0.0.1:9910 \
CITADEL_TOKEN_FILE=.cache/fleet-preview/center-data/admin_token \
CITADEL_UI_HEIGHT=1500 node scripts/ui_smoke.mjs
```

- 73 个测试覆盖 WAF/绕过、限流/风险/封禁、网关+控制台 HTTP、RBAC、告警、白名单、ingest、指标、可信代理、中心/节点入网/策略/事件/吊销、配置校验；
- UI smoke 验证 8 个导航视图（中心会看到“节点管理”）、告警抽屉、无 console error，并写 `.cache/ui-smoke/`；
- 截图最后人工看一眼：节点表、告警节点列、筛选器、中心顶部 `CENTER` 标记；
- 不要在测试中把真实 token 写进日志/断言失败输出。

### 多节点本地联调（无 Docker）

1. 用 `config.demo.json` 生成中心配置（`fleet.role=center`、独立 data_dir/control port，`mode=demo` 时保留 loopback gateway 字段）；
2. 启动中心，读 `data_dir/node_enrollment_token`；
3. 给每个节点副本生成配置（`fleet.role=node`、center_url 指向中心、独立 gateway/control port、`feeds.enabled=false`、sync_seconds=3）；
4. 启动节点，`curl /api/nodes` 确认 online；
5. 通过节点本地 `/api/simulate` 触发流量，等 1 个 sync 周期，在中心看 `events?node_id=...`、`/api/alerts` 的 node_id；
6. 在中心 `/api/ban`，下一节点心跳后本地 `bans` 出现 `source=center`；
7. 中心 `/api/nodes/revoke`，节点心跳应 401。

## 9. 安全不变量（改代码前先读）

- 不发起任何对外扫描/攻击/DDoS/漏洞利用；节点/中心不主动连接外部攻击者 IP；
- 不把节点/管理中心 API 令牌写入事件、日志、URL query 或响应（除创建时一次性返回）；
- `/api/node/*` 只有节点 token；节点 token 只有 `/api/node/*`；
- 生产必须 HTTPS（中心反向代理）；`trusted_proxies` 只信真实代理；
- `allowlist` 优先于封禁；`0.0.0.0/0`/`::/0` 禁止；安全护栏不可被 API 绕过；
- 规则/情报必须验签+哈希+防回滚+良性自测；下载内容不执行；
- UI 动态文本必须转义；CSP 只允许 self；不要把 token 放进查询串（hash fragment 除外，前端会立刻清）；
- 不为通过测试而放宽速率、地址护栏或认证逻辑。

## 10. 已知边界与建议下一步

当前仍**未包含**：SSO/OIDC、人员账号/MFA/双人审批、多租户、PostgreSQL/多中心 HA、节点分组/灰度策略、远程升级/重启/远程配置下发、Linux 主机防火墙驱动（nftables/iptables）、节点删除/重命名、合规认证。

建议按风险优先级推进：

1. 人员 IAM（OIDC + 多用户 + 角色）；
2. 中心 PostgreSQL 与高可用；
3. 节点分组、分批/灰度策略与操作审计；
4. 中心主动命令通道（签名、幂等、可回滚）；
5. Linux nftables 驱动与更完整的 WAF/可观测性。

## 11. 常见问题

| 现象 | 定位 |
|---|---|
| 节点显示 offline | 中心 `last_seen_at` 与 heartbeat 阈值；节点 `/healthz` 或 `fleet.sync_error` 事件；检查 center_url/TLS/代理 |
| 节点入网 401 | `node_enrollment_token` 是否轮换；节点配置里的 token 文件是否可读 |
| 节点心跳 401 | 节点是否被吊销；node_credentials 是否属于这个中心；需要重新入网时换唯一名称 |
| 中心没有节点事件 | NodeAgent 首次入网把 cursor 设在当前最新 id，只上传入网后的事件；检查 `fleet_node_event_cursor` |
| 中心策略 revision 不变 | 是否走 `ban_ip/sync_feed/add_allowlist` 等会 bump 的入口；直接改 DB 不会 bump；重启/手工测试时需 `_bump_fleet_policy()` |
| 节点策略不更新 | 心跳响应 revision 是否变；节点 logs/`fleet.sync_error`；`fleet_center_policy` 是否写入；规则包校验是否失败（`fleet.policy_rejected`） |
| 中心看不到节点本地自动封禁 | 当前只看节点摘要 `active_bans` 和 `ban.auto` 事件/告警；中心 ban 列表是中心策略名单，不是全节点 union |

## 12. 发布

提交前确保 `git status` 干净；新功能常规提交到 `main`，然后 `./scripts/release.sh minor "说明"`。
发布脚本会跑 73 个测试、bump `citadel/__init__.py` 与 `pyproject.toml`、commit、annotated tag、原子 push main + tag；大体积提交推送使用 HTTP/1.1 + 大 postBuffer 规避本地 Git 401 问题。规则见 [RELEASING.md](RELEASING.md)。
