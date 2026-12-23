# 多节点：一个中心控制台 + 多台边缘节点

`fleet.role` 把同一个 Citadel 代码库分成三种运行方式：

| `fleet.role` | 运行内容 | 用途 |
|---|---|---|
| `standalone` | 网关 + 本地控制台（默认） | 单机部署 |
| `center` | 中心控制台 + 调度器，**不启动网关** | 节点注册、心跳、事件/告警汇总、策略下发 |
| `node` | 本地网关 + 本地控制台 + NodeAgent | 保护本机流量并向中心上报 |

中心与节点使用同一个 Python 包、同一份 SQLite 逻辑，但数据目录互相独立。

```text
                中心主机 center.example.com:8787（HTTPS 由反代终止）
                ┌────────────────────────────────────────────────┐
                │ Citadel Center                                 │
                │  总览 / 节点管理 / 告警处置 / 策略与白名单       │
                │  节点表 / 事件聚合 / 告警归并 / 策略快照         │
                └───────────────▲────────────────────────────────┘
                         出站 HTTPS │（节点主动连接）
        ┌─────────────────┼───────────────────────┐
        │                 │                       │
  ┌─────┴───────┐   ┌─────┴───────┐         ┌─────┴───────┐
  │ edge-01     │   │ edge-02     │   ...   │ edge-N      │
  │ 本地网关     │   │ 本地网关     │         │ 本地网关     │
  │ /api 网关   │   │ /api 网关   │         │ /api 网关   │
  │ 本地 SQLite  │   │ 本地 SQLite  │         │ 本地 SQLite  │
  └─────────────┘   └─────────────┘         └─────────────┘
```

节点只需要**出站访问中心控制台端口**；中心不会主动连接节点。

## 1. 中心：启动与验收

以主机 systemd 部署为例（目录、端口可替换）：

```bash
cp config.center.example.json /etc/citadel/config.center.json
# 编辑 data_dir、control.host/port；中心不使用 gateway 配置
.venv/bin/python -m citadel serve --config /etc/citadel/config.center.json
```

要求：

- `fleet.role` 必须是 `center`；
- 控制台访问方式与单节点一样：默认仅 loopback，公网远程运维请通过 VPN / TLS 代理；
- 如果节点在另一台主机，需要让节点能访问到 `control.host:control.port`，通常是反向代理后的 HTTPS 地址；
- `control.host` 改为 `0.0.0.0` 需要 `mode=production` 且 `control.allow_remote=true`（容器模板就是这种组合），但宿主机端口必须只对节点网络开放。

第一次启动会生成 `data_dir/node_enrollment_token`（600）。读取它：

```bash
.venv/bin/python -m citadel node-enrollment-token --config /etc/citadel/config.center.json
```

这是**共享入网令牌**。拿到它的人可以注册新节点，应像凭据一样保管。轮换它：

```bash
.venv/bin/python -m citadel node-enrollment-token --config /etc/citadel/config.center.json --rotate
```

轮换只影响之后的节点注册；已入网节点使用自己的节点令牌，不会立刻失效。控制台管理员令牌仍是 `data_dir/admin_token`，用 `login-url` 登录。

登录中心后，左侧会出现 **节点管理**。页面列出：

- 节点名、node id、主机名、版本、模式；
- 在线 / 离线 / 等待心跳 / 已吊销；
- 最近心跳时间；在线阈值是 `max(30, min(300, 3 × heartbeat_seconds))` 秒；
- 节点上报的本地态势（24h 请求/拦截/封禁）与已上报事件条数；
- 节点告警数（中心归并后的 `alert_counts`）；
- admin 可以吊销节点。

CLI 列表：

```bash
.venv/bin/python -m citadel nodes --config /etc/citadel/config.center.json
.venv/bin/python -m citadel nodes --config /etc/citadel/config.center.json --json
```

## 2. 边缘节点：配置与启动

推荐用 `config.node.example.json` 复制后修改：

```json
{
  "mode": "production",
  "data_dir": "/var/lib/citadel-node",
  "gateway": {
    "host": "127.0.0.1",
    "port": 8080,
    "upstream": "http://127.0.0.1:9000",
    "trusted_proxies": ["127.0.0.1/32", "::1/128"]
  },
  "control": { "host": "127.0.0.1", "port": 8787 },
  "fleet": {
    "role": "node",
    "center_url": "https://center.example.com:8787",
    "name": "edge-01",
    "enrollment_token_file": "/etc/citadel/enrollment_token",
    "sync_seconds": 10,
    "batch_size": 100,
    "timeout_seconds": 10,
    "verify_tls": true
  }
}
```

启动：

```bash
install -m 600 /path/from/center/enrollment_token /etc/citadel/enrollment_token
.venv/bin/python -m citadel serve --config /etc/citadel/config.node.json
```

首次运行流程：

1. NodeAgent 用入网令牌 `POST /api/node/enroll`；
2. 中心生成 `node_id` 与一次性 `node_token`，将其哈希写入节点表；
3. 节点把 `node_id` / `node_token` 写入 `data_dir/node_credentials.json`（600）；
4. 节点每 `sync_seconds` 发送心跳与本地摘要；
5. 节点从 `GET /api/node/policy` 拉取中心策略并应用到本地引擎；
6. 节点把本地新事件批量 `POST /api/node/events` 上传到中心；
7. 中心以 `node_id` 存储事件、归并告警，并在节点列表里显示在线。

节点使用 `node_credentials.json` 记住身份；**不要删除或把该文件复制到另一台机器**。凭据文件权限应为 600。

### 节点配置字段

| 字段 | 默认 | 说明 |
|---|---|---|
| `fleet.role` | `standalone` | `center` 或 `node` |
| `fleet.center_url` | — | 节点的中心基址，必须 `http(s)://host[:port]`，节点只需出站访问 |
| `fleet.name` | 主机名 | 节点显示名；必须唯一（包括已吊销节点也不可重名） |
| `fleet.enrollment_token` | — | 直接写共享入网令牌；通常改用文件 |
| `fleet.enrollment_token_file` | — | 入网令牌文件路径，运行时读取 |
| `fleet.sync_seconds` | 15 | 心跳/上报间隔，1–3600 秒；心跳超时阈值随之计算 |
| `fleet.batch_size` | 100 | 单次事件上传最大 200；超过会自动分批 |
| `fleet.timeout_seconds` | 10 | 到中心的 HTTP 超时 |
| `fleet.verify_tls` | `true` | HTTPS 证书校验；生产不要关闭 |
| `fleet.ca_file` | 系统 CA | 私有 CA 的证书文件 |

节点配置可以同时使用 `gateway`、`protection`、`integrity`、`enforcement` 等原有字段；本地网关仍按这些配置执行。生产节点通常应设置 `feeds.enabled=false`，把签名规则和情报来源交给中心统一下发；若保留本地 feed，它会与中心策略并存，容易造成规则版本不清。

## 3. 中心到底统一了什么

### 中心 → 节点（策略分发）

`GET /api/node/policy` 返回当前快照，核心内容：

```json
{
  "schema": 1,
  "revision": 3,
  "changed": true,
  "generated_at": "2026-12-23T05:56:00Z",
  "source": "center",
  "bans": [
    {"ip": "203.0.113.200", "reason": "中心研判：跨节点共享封禁", "expires_at": 1800003600, "source": "manual"}
  ],
  "allowlist": ["192.0.2.0/24"],
  "rule_pack": {"schema": 1, "rules": []},
  "rules_total": 18
}
```

- `bans`：中心当前所有 active ban（中心的手动封禁、中心 feed 封禁等）。节点落地时来源记为 `center`；本地的 `manual` / `auto` 封禁保留，不会被中心移除；
- `allowlist`：中心 config 白名单 + 中心控制台动态白名单；节点与本地白名单合并使用；
- `rule_pack`：中心当前 custom rule pack（如果有），节点通过和签名 feed 相同的 `RuleSet.from_custom_pack` 校验后再应用；没有 center pack 时回落到内置规则；
- `revision`：中心每次策略变化递增（`fleet_policy_revision` meta）。节点心跳拿到 revision 后，只有不同才请求完整快照；
- 节点把最后一份成功应用的快照保存到本地 meta `fleet_center_policy`，离线重启时先恢复它。中心策略不能降级（revision 必须大于本地已应用版本）。

中心策略是**最终权威**的一部分，但不会清除节点本地 `auto` / `manual` 封禁；所以节点可能同时有中心封禁与本地自动封禁。中心“封禁名单”页面展示的是中心策略名单（feed / 中心手动等），节点本地自动封禁可通过节点告警与流量日志观察。

### 节点 → 中心（遥测与事件）

心跳：

```http
POST /api/node/heartbeat
Authorization: Bearer <node_token>

{"version":"0.3.0","hostname":"edge-01","mode":"production","heartbeat_seconds":10,
 "summary":{"stats":{"requests_24h":27,"blocked_24h":13,"active_bans":7},"threat":{...},"integrity":{"status":"clean","files":10}}}
```

响应包含 `policy_revision`。中心保存 `last_summary` / `last_seen_at`，节点列表据此显示在线状态和本地态势。

事件上传：

```http
POST /api/node/events
Authorization: Bearer <node_token>

{"events":[{"node_event_id":42,"ts":1800000000,"layer":"outer_wall","type":"request.blocked",
            "severity":"high","ip":"203.0.113.66","action":"block","message":"...","details":{...}}]}
```

- `node_event_id` 是节点本地 `events.id`；
- 中心按节点保存 `last_event_id` 水位：`node_event_id <= last_event_id` 即视为重复，批量重试是幂等的；新的 id 进入中心 `events`（`node_id` + `node_event_id`）；
- 中心为这些事件重新做告警归并（fingerprint 含 node_id，不同节点的同 IP 事件不会错误合并）；
- 一条节点事件会保留原 `layer/type/severity/ip/action/message/details`；告警会带 `node_id`；
- 心跳/事件上报均需节点令牌；节点令牌只能调用 `/api/node/*`，不能用普通控制台 API。

### 当前没有由中心统一下发的配置

`protection.ban_threshold`、`rate_capacity`、`tarpit_*`、`honeypot_paths`、`integrity.watch_paths`、`enforcement.mode`、Webhook 等仍按每个节点自己的配置执行。中心策略目前只覆盖封禁/白名单/WAF 规则包。这避免了把不适用于所有主机的阈值、路径与系统权限一刀切。

## 4. 离线、重试与吊销

- **中心不可达**：NodeAgent 标记 `disconnected`/`unauthorized` 并记录 `fleet.sync_error`；本地网关继续用最后成功应用于内存和 `fleet_center_policy` 的策略工作；
- **本地事件缓存**：节点事件落本地 SQLite，同时维护 `fleet_node_event_cursor`；中心恢复后从上次成功批次续传；重试批次受中心 `last_event_id` 水位去重；
- **离线判定**：中心用 `last_seen_at` 与节点自报 `heartbeat_seconds` 计算；
- **吊销节点**：管理员在节点管理点“吊销”，或：

  ```bash
  curl -X POST http://127.0.0.1:8787/api/nodes/revoke \
    -H "Authorization: Bearer $ADMIN_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"node_id":"nd_…"}'
  ```

  吊销立即让节点令牌 401，节点状态变 `revoked`。已吊销节点不会重新接受心跳。节点若是被误吊销/重装，当前需要从中心清掉旧节点记录或用不同节点名重新接入（名称唯一，令牌也不复用），不要直接复制旧的 `node_credentials.json`；
- **不要直接改节点 SQLite 的事件 id/水位**；重置节点数据后，旧的 `last_event_id` 水位会导致新事件被中心当重复丢弃，需要按新节点重新入网。

## 5. 安全清单

- `center_url` 生产必须使用 HTTPS（`verify_tls=true`）；不要在不加密网络传入网令牌和节点令牌；
- 入网令牌是整个节点群的共享凭据：定期轮换、限制文件权限、不要写进镜像/仓库；
- 节点令牌哈希存中心，明文只在节点 `node_credentials.json`；吊销立即失效；
- 节点只允许调用 `/api/node/*`；普通 API token 不能冒充节点，节点 token 也不能读控制台；
- 节点主动出站连接，中心无需开放到节点的入站端口；
- 中心控制台按原安全边界只暴露于 VPN/身份感知代理；TLS 终止后节点来源 IP 不被用于身份认证，身份来自 token；
- 中心版自身没有多副本高可用：SQLite 单节点；节点数增长时先评估心跳/上报写入压力；
- “中心控制台” != “SSO/人员 IAM”：管理员仍使用 `admin_token`；人员账号/权限仍是路线图；
- 事件/告警 details 可能含敏感信息；节点上传前请自查本地事件 message/details 不被业务代码塞入凭据。

## 6. 当前限制与下一步

- 无分组 / 标签策略、无灰度发布、无节点维护窗口；策略是全局快照；
- 无远端命令通道（远程重启、远程升级、下发节点配置均未实现）；
- 节点本地自动封禁不会自动成为中心策略：如需“一个节点发现 → 全网封禁”，需要从中心告警人工/API 封禁，或后续做人工确认的联动封禁；
- 没有节点删除 / 重命名 UI；已吊销节点保留用于审计；
- 无多中心 HA、无 PostgreSQL、无 per-node 租户隔离；
- 节点上报为轮询 + 批量 HTTP，不是流式/消息队列；几十到数百节点时应换异步队列与更强控制面存储。
