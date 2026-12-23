# Citadel — 架构与安全模型

## 1. 设计目标

Citadel 是一个**本地运行、可部署、可审计**的入口防护与安全运营系统：

- 在请求路径最前面执行封禁名单，再按顺序执行令牌桶限流、诱饵检测、WAF、风险评分与自动封禁；
- 用明确的检测/响应分层组织事件，而不是把所有判断写成一个 `if bad_ip`；
- 把运营动作做实：签名情报更新、完整性巡检、告警确认/指派/解决、白名单变更、API 令牌、事件接入、证据导出；
- 每项动作都有边界和审计：不因封禁误伤控制面，不接受未验签的远程内容，不做任何外发“报复”。

它不是杀毒引擎、DDoS 清洗服务或已获认证的商业 WAF；安全边界和未包含能力见 README 与 `SECURITY.md`。

## 2. 组件

| 组件 | 位置 | 职责 |
|---|---|---|
| 网关 | `citadel/gateway.py` | 监听入口、解析请求与可信代理头、执行决策、返回 403/429/诱饵或代理上游 |
| 决策引擎 | `citadel/engine.py` | 白名单 → 活跃封禁 → 令牌桶 → 诱饵 → WAF → 风险评分/自动封禁 |
| 规则引擎 | `citadel/rules.py` | 12 条不可覆盖的核心规则 + 签名情报包提供的声明式正则；良性样本自检 |
| 安全策略 | `citadel/policy.py` | `BanPolicy` 地址护栏、`TokenBucketLimiter`、`RiskTracker` 滑动窗口 |
| 状态库 | `citadel/store.py` | SQLite：`events`、`bans`、`feed_history`、`meta`、`alerts`、`api_tokens`、`allowlist_entries` |
| 服务层 | `citadel/service.py` | 情报、封禁、白名单、告警、令牌、事件接入、指标、健康与证据 |
| 控制面 | `citadel/control.py` + `citadel/static/` | 带 RBAC 的 JSON API、单页控制台、Prometheus 指标、静态资源（CSP） |
| 节点 Agent | `citadel/fleet.py` | 节点入网、心跳、批量事件上报、中心策略拉取；中心侧节点表与策略快照由 service/store 实现 |
| 情报更新 | `citadel/feeds.py` | Ed25519 验签、SHA-256 文件校验、单调版本防回滚、规则包白名单与原子应用 |
| 完整性 | `citadel/integrity.py` | 对配置目录做 SHA-256 基线，发现新增/删除/修改并产生高危告警 |
| Webhook | `citadel/beacon.py` | 轮询高危事件并批量投递，带冷却与失败重试 |
| 封禁驱动 | `citadel/enforcement.py` | 默认 `dry_run`（仅网关层）；可选 macOS PF 驱动只维护独立 PF 表 |
| 调度器 | `citadel/scheduler.py` | 周期情报同步、完整性检查、封禁同步、Webhook 轮询、保留期清理 |
| 演练器 | `citadel/simulator.py` | 只向 `127.0.0.1` 网关发送训练流量，来源使用 RFC 5737/3849 文档地址 |

## 3. 请求流水线

```mermaid
sequenceDiagram
    participant C as 客户端
    participant P as TLS 代理（可选）
    participant G as Citadel 网关
    participant E as 决策引擎
    participant S as SQLite 状态库
    participant U as 受保护上游 / 演示站

    C->>P: HTTPS 请求
    P->>G: 127.0.0.1:8080（可信代理 XFF）
    G->>G: 解析来源 IP、读取上限内 body 与 URL
    G->>E: RequestView
    alt 白名单
        E-->>G: allow（审计）
    else 活跃封禁
        E->>S: request.blocked 事件（可进入告警队列）
        E-->>G: 403
    else 令牌桶耗尽
        E->>S: request.throttled / 风险 +15
        E-->>G: 429 + Retry-After
    else 诱饵路径
        E->>S: request.deceived / 风险 +100 / 可自动封禁
        E-->>G: 200 纯虚构响应
    else WAF 命中
        E->>S: request.blocked + rule_ids + 截断证据
        E->>E: 风险累计，必要时自动封禁
        E-->>G: 403（可选短延迟）
    else 通过
        E->>S: request.allowed
        E-->>G: allow
    end
    G->>U: 允许时转发
    U-->>G: 响应
    G-->>C: 加安全响应头后返回
```

### 3.1 各层触发与效果

| 层（事件 `layer`） | 触发 | 响应 | 风险/封禁 |
|---|---|---|---|
| 边界防护 `outer_wall` | 当前 IP 有未撤销、未过期封禁 | HTTP 403 JSON | 直接拦截 |
| 速率限制 `moat` | 每来源令牌桶（默认容量 12、0.25 个/秒） | 429 + `Retry-After` | 每次 +15 |
| 诱饵检测 `barbican` | 配置的路径如 `/.env`、`/admin`、`/wp-login.php` | 200 + 纯虚构配置/登录页 | 每次 +100；通常一次触发封禁 |
| 文件完整性 `inner_wall` | 基线文件被增/删/改 | 不自动回滚；高危告警 | 不改变请求路由 |
| 告警通知 `beacon` | 新高危事件 | 告警队列 + 可选 Webhook | 不改变请求路由 |
| 策略与情报 `keep` | 管理员/CLI/调度动作 | 验签更新规则、封禁/解封、证据导出 | 审计留痕 |
| 外部接入 `ingest` | 外部 Agent 推送事件 | 写入事件流，高危事件生成告警 | 不直接改封禁（由运营人员判断） |

WAF 检查 `path`、`query`、`body`、`user_agent`、`method`，对 URL 最多解码两次后匹配，以覆盖常见编码绕过；字段截断到 16 KB，不执行任何下载内容。

### 3.2 自动封禁

- 阈值默认 `80`；窗口默认 `900` 秒（内存滑动窗口）。
- 达到阈值且 `auto_ban=true` 时写入封禁名单并记录 `ban.auto`。
- 24 小时内重复自动封禁会递增时长：`ban_minutes × 24h 内自动封禁次数`，上限 `max_ban_minutes`。
- 封禁后清零该 IP 的风险窗口与令牌桶。
- 护栏：白名单优先；回环、链路本地、组播、未指定地址永不封；生产拒绝所有非全局地址；demo 额外允许 RFC 5737 / RFC 3849 文档地址。

### 3.3 来源 IP 与可信代理

- 默认只使用 TCP 对端地址。网关忽略 `X-Forwarded-*`，直到对端地址属于 `gateway.trusted_proxies`。
- 仅当对端是可信代理时，才解析 `X-Forwarded-For`：从左到右的列表中**从右向左找第一个非可信地址**，避免信任客户端伪造的链头。
- `demo` 模式允许 loopback 对端通过 `X-Citadel-Client-IP` 模拟来源；`production` 强制关闭该 header 信任。
- 控制台反向代理的客户端 IP 不参与封禁策略；控制面应放在 VPN/身份感知代理后。

## 4. 告警队列与事件归并

- 在 SQLite 中，`Store.add_event()` 插入事件时同步检查是否触发告警。
- 触发条件：`severity` 为 `high` 或 `critical`，并且类型属于 `ban.auto`、`request.blocked`、`request.deceived`、`integrity.changed`、`feed.rejected`、`system.enforcement_error`、`beacon.failed`、`upstream.error`，或任何 `ingest.*`。
- 归并 fingerprint = `type|ip`（无 IP 用 `global`）。最近 30 分钟内相同 fingerprint 的 `open`/`acknowledged` 告警会被更新：`occurrences += 1`、`last_seen`、严重级别取更高、`event_id` 指向最新事件；否则新建 `open` 告警。
- 状态 `open → acknowledged → resolved`，保存 `assignee`、`note`、`updated_at`；更新会写 `alert.updated` 审计事件。
- 告警是**运营队列**，不是唯一原始证据；事件仍完整保留在 `events` 中。被合并的告警 `description` 保存最近事件 details 的 JSON 文本（截断 1200 字符）。

## 5. 访问控制与 API

- 引导管理员令牌保存在 `data_dir/admin_token`（600），角色固定 `admin`。
- API 令牌通过在 `api_tokens` 中保存 SHA-256 哈希；明文仅在 `POST /api/tokens` 响应中返回一次。`prefix` 供人工识别，`last_used_at` 每次认证更新，`revoked_at` 立即失效。
- 角色：`viewer`（读）、`analyst`（读 + 处置）、`admin`（全部）、`ingest`（仅事件接入）。每个 `/api/*` 都在控制层检查角色。
- 令牌在浏览器存于 `sessionStorage`。URL fragment `#token=` 不会发往服务器，前端读取后立即用 `history.replaceState` 清除。
- 外部事件接入：`POST /api/ingest/events`，1–100 条、128 KiB 上限；type 校验后加 `ingest.` 前缀，details 上限 8 KiB，附 `source` 与 `ingest_actor`；高危/严重事件触发告警归并。
- 完整端点与权限矩阵见 `docs/API.md`。

## 6. 白名单

- 配置快照中的 `protection.allowlist` + 动态表 `allowlist_entries` 合并为运行中的 `BanPolicy.allowlist`。
- 动态添加 CIDR 后立即刷新，并撤销**落入该网段**的 active ban（写 `allowlist.added` 审计事件），同时 `sync_enforcement()`。
- 不允许 `/0`；配置快照项不能在控制台/API 中移除。
- 进程启动时从数据库恢复动态白名单；修改白名单不需要重启。

## 7. 签名情报与自动规则更新

### 7.1 清单格式

`feeds/manifest.json`：

```json
{
  "schema": 1,
  "feed": "citadel-demo",
  "version": 2026122201,
  "generated_at": "2026-12-22T09:00:00Z",
  "files": [
    {"name": "malicious_ips.json", "kind": "ip_feed", "sha256": "..."},
    {"name": "waf_rules.json", "kind": "rule_pack", "sha256": "..."}
  ],
  "signature": "base64(Ed25519 sign(canonical JSON without signature))"
}
```

流程：

1. 从 `feeds.manifest` 的本地路径或 HTTPS URL 读取，限制大小；
2. 去掉 `signature`，以排序键、无多余空格的 canonical JSON 对 Ed25519 验签；
3. `version` 必须是整数且不低于已应用版本（防回滚）；
4. 逐文件核对 SHA-256，限制总大小与文件名（禁止路径分隔符）；
5. IP 条目校验合法 IP 与 ISO 到期时间；规则只接受白名单字段、受限正则、1–100 分与受控 severity；
6. 拒绝 `core.*` 保留 ID，并用内置良性样本与可选 `tests` 自测规则；
7. 在 SQLite 事务中写入规则快照、封禁增量、版本元数据和历史；出错整体回滚。

调度器每 `feeds.sync_seconds`（默认 300 秒）重跑同一流程。`demo` 首次启动立即应用包内版本；相同版本返回 `up_to_date`。

### 7.2 人工解封与情报冲突

- 手动/自动封禁优先于情报：同一 IP 已经生效时，情报刷新不会覆盖它；
- 管理员解封写入 `revoked_at`。同一条仍在的情报**不会**在下次同步时重新封禁该 IP，直到管理员再次手动封禁；
- 情报移除的 IP，其 `threat_feed` 封禁以 `feed_removed` 失效。

### 7.3 Demo 密钥

`feeds/demo_private.pem` 与 `feeds/demo_public.pem` 仅用于本地演练。生产必须用 `scripts/generate_feed_keys.py` 生成新密钥，把私钥离线保管，只配置公钥路径，并替换清单与对应情报包。

## 8. 完整性

- 监控路径来自 `integrity.watch_paths`；忽略缓存目录与 `.DS_Store`（可配置）。
- 基线保存绝对路径、SHA-256、大小与 `mtime_ns`；不保存文件内容、不外发。
- 每次巡检比较新增、删除、修改；相同变化集合只记录一次 critical `integrity.changed`，`signature` 改变时再次告警。
- 不自动回滚；重建基线需要管理员显式执行 `python -m citadel integrity init`，确认当前文件可信。

## 9. 存储与调度

- SQLite：`events`、`bans`、`feed_history`、`meta`、`alerts`、`api_tokens`、`allowlist_entries`、`nodes`，WAL 模式、线程锁、`busy_timeout`。`events`/`alerts` 有 `node_id`；`events` 还有 `node_event_id`。
- 数据目录默认 `.citadel-data/`（700）；`admin_token` 600、256-bit 随机、首次需要时生成；`integrity_baseline.json` 与 `citadel.db` 同目录。
- 调度器单守护线程：情报同步、完整性检查、封禁驱动同步、Webhook 轮询、事件保留清理。
- 事件默认保留 14 天（demo）/30 天（docker 模板）；风险窗口与令牌桶是内存状态，重启归零；封禁、规则、基线、事件、告警、令牌与情报版本持久化。
- `/metrics` 每次请求即时计算指标（gauge），没有单独时序库。

## 10. 部署与控制面的边界

- 默认控制台绑定 loopback。`control.host=0.0.0.0` 只在 `mode=production` 且 `control.allow_remote=true` 时允许；容器模板显式使用该组合，并把宿主端口映射限制到 127.0.0.1。
- 管理端应放在 VPN/身份感知代理后。应用令牌是 Authorization 的最后一道校验，不替代人员 SSO/OIDC。
- `/healthz`、`/readyz`、`/metrics` 无认证，只应暴露在内网/VPN。
- 静态页 CSP 仅允许 `'self'` 脚本/样式；所有动态数据渲染前 HTML 转义；API 响应带 `Cache-Control: no-store`。
- 管理 API 请求体、网关 body、URL 长度与上游响应都有硬上限。配置支持 `${ENV_VAR}` 展开。
- 容器以 UID 10001 运行，根文件系统可只读（数据卷 `/data` 可写）；systemd 模板限制可写路径与权限。

## 11. 明确边界与未包含

- 单进程 HTTP/1.0 网关，不支持 WebSocket、流式代理、HTTP/2 与大流量 DDoS 清洗；
- 没有 PostgreSQL、多副本高可用或主从；SQLite 单机；
- 没有人员账号、SSO/OIDC、MFA、双人审批、多租户、外部认证/渗透测试/合规认证；
- 没有 Linux 主机级防火墙驱动；macOS PF 是可选手工启用；
- 风险窗口与令牌桶为内存状态，重启归零；持久封禁不受影响；
- 不实现“打回去”：不扫描外部目标、不执行漏洞利用、不发起 DDoS；主动防御是本地、可逆、可审计的封禁、诱饵、延迟、告警与取证。

## 12. 多节点：中心控制面 / 数据面

### 12.1 角色与进程

- `fleet.role=center`：`Runtime` 不启动 `GatewayServer`，只启动控制台、调度器。节点通过中心 control 端口注册、心跳、上传事件并拉取策略。
- `fleet.role=node`：启动本地网关、本地控制台、调度器与 `NodeAgent` 线程；节点流量防护仍在其本机网关完成。节点只发起出站连接。
- `fleet.role=standalone`：默认的单机完整模式，不使用中心。

### 12.2 身份

- **入网令牌**：中心 `data_dir/node_enrollment_token` 的共享秘密（600）；`POST /api/node/enroll` 验证它，创建一个节点记录与 `ct_node_...` 一次性节点令牌。
- 节点令牌哈希存 `nodes.token_hash`，明文仅保存在节点 `node_credentials.json`；节点认证走 `Citadel.authenticate_node_token()`。
- `role=node` 的 principal 只可调用 `/api/node/{enroll,heartbeat,events,policy}`（enroll 是入网前 token）的路由；普通 API token 与节点 token 不能互相越权。
- `POST /api/nodes/revoke` (admin) 设置 `revoked_at`，节点令牌立即 401。

### 12.3 事件与告警汇入

- 节点本地写入 `events` 后，NodeAgent 按 `fleet_node_event_cursor` 增量批量 `POST /api/node/events`；
- 中心 `nodes.last_event_id` 是每节点幂等水位：`node_event_id <= last_event_id` 被跳过；事务内写事件并更新水位；
- 中心事件带 `node_id` / `node_event_id`；告警 fingerprint 变为 `node:<node_id>|type|ip`，不同节点不会合并。中心告警列表/事件列表支持 `node_id` 过滤。
- NodeAgent 首次入网把 cursor 放在当前最新 event id，只上传入网之后发生的事件；避免上线时回灌全部历史。

### 12.4 策略分发

- `meta.fleet_policy_revision` 是全局策略计数器；`ban_ip`、`unban_ip`、`add_allowlist`、`remove_allowlist`、`sync_feed` 成功和中心规则包变动会 `_bump_fleet_policy()`。
- 心跳响应返回当前 revision；节点 `applied_center_policy_revision` 不同时调用 `GET /api/node/policy?known_revision=N`，相同则最小响应 `changed:false`。
- 快照内容：`bans`（中心所有 active bans）、`allowlist`、`rule_pack`（中心 `custom_rule_pack`）。节点 `apply_center_policy()` 校验 schema/revision/IP/CIDR/规则包后应用；旧的 revision 被拒绝。
- 落地语义：`Store.apply_center_bans()` 只替换 `source=center` 的封禁，节点本地 `manual`/`auto` 保留；中心快照中的白名单与本地 config/动态白名单合并；规则包在内存中替换节点 `rules`，不覆盖节点本地 signed feed 的 meta（节点应把 `feeds.enabled` 设为 false 让中心负责规则）。
- 节点将最后成功快照写入 `meta.fleet_center_policy`，启动时 `_restore_center_policy()` 恢复；中心不可达时继续用最后策略，事件本地缓冲，恢复后按 cursor 补传。

### 12.5 在线判定与观测

- `list_nodes` 依据 `last_seen_at`、`heartbeat_seconds` 计算 online/offline/pending/revoked；阈值 `max(30, min(300, 3 × heartbeat_seconds))`。
- `/api/overview` 增加 `fleet`、`fleet_summary`；`/metrics` 增加 nodes 与 policy revision 指标；控制台节点页显示每节点 summary、事件数、告警数、最近心跳，并支持吊销与告警/日志节点过滤。
- 中心自身 `overview` 的请求/拦截统计来自聚合后的 `events`，但中心 `bans` 列表只表示中心策略名单；节点本地自动封禁不自动进入中心策略。若要中心统一封禁，由人工/API 在中心执行 `ban_ip` 后经策略 revision 下发。

### 12.6 当前边界

单中心 SQLite、无 HA；无节点分组/灰度、远程命令通道、远程配置（阈值/限流/诱饵等仍由节点本地配置）、节点删除/重命名。详见 `docs/FLEET.md`。
