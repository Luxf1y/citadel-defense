# HTTP API

控制台服务默认位于 `http://127.0.0.1:8787`。除 `/healthz`、`/readyz`、`/metrics` 与静态资源外，所有 `/api/*` 都需要 Bearer 令牌。

```bash
curl -sS http://127.0.0.1:8787/api/overview \
  -H "Authorization: Bearer $CITADEL_ADMIN_TOKEN"
```

## 令牌与角色

- `data_dir/admin_token` 是一把引导管理员令牌，角色为 `admin`；由服务自动创建（权限 600）。
- API 令牌通过 `POST /api/tokens` 或控制台「接入与集成」创建，明文只返回一次，存储为 SHA-256 哈希。
- 令牌通过 `POST /api/tokens/revoke` 立即吊销。
- 角色：`viewer`（只读）、`analyst`（研判/处置）、`admin`（管理）、`ingest`（只写事件接入）；另有独立的 `node` 节点令牌，见“中心 / 节点接口”。

| 端点 | viewer | analyst | admin | ingest |
|---|:---:|:---:|:---:|:---:|
| `GET /api/auth/me` | ✅ | ✅ | ✅ | ✅ |
| 除 `/api/tokens` 外的其他 `GET /api/*` | ✅ | ✅ | ✅ | — |
| `POST /api/ban`、`/api/unban` | — | ✅ | ✅ | — |
| `POST /api/alerts/update` | — | ✅ | ✅ | — |
| `POST /api/integrity/check` | — | ✅ | ✅ | — |
| `POST /api/simulate`（仅 demo） | — | ✅ | ✅ | — |
| `POST /api/sync` | — | — | ✅ | — |
| `POST /api/allowlist`、`/api/allowlist/remove` | — | — | ✅ | — |
| `GET /api/tokens`、`POST /api/tokens`、`/api/tokens/revoke` | — | — | ✅ | — |
| `POST /api/ingest/events` | — | — | ✅ | ✅ |

`analyst` 与 `viewer` 只收到可读数据；`ingest` 除 `/api/auth/me` 外无法读取控制台数据。401 表示缺少/失效令牌；403 表示角色不足。

## 状态与配置

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/auth/me` | 当前令牌主体与权限（不返回令牌） |
| GET | `/api/overview` | 总览：统计、60 分钟趋势序列、层状态、情报/完整性/强制状态 |
| GET | `/api/events?limit=250&ip=&layer=&min_severity=&node_id=` | 最近事件（最大 500），可按节点过滤 |
| GET | `/api/alerts?status=open&severity=high&limit=200&node_id=` | 告警列表与计数，可按节点过滤 |
| GET | `/api/bans?active_only=1` | 封禁记录（所有/active） |
| GET | `/api/allowlist` | 配置快照白名单 + 控制台动态白名单 |
| GET | `/api/feed` | 情报状态、历史、全部 WAF 规则 |
| GET | `/api/integrity` | 完整性状态、diff 与最近检查时间 |
| GET | `/api/evidence?ip=198.51.100.5` | 脱敏证据 JSON |
| GET | `/healthz`、`/readyz` | 公共健康/就绪状态 |
| GET | `/metrics` | Prometheus 文本指标 |
| GET | `/api/nodes` | 节点列表：在线状态、最近心跳、本地 summary、告警计数与总数摘要 |

`GET /api/nodes`、`/api/events`、`/api/alerts` 对 `viewer`/`analyst`/`admin` 只读开放；节点列表中的 `last_summary` 来自节点自报，是展示数据，不用于鉴权。

## 告警处置

```http
POST /api/alerts/update
Content-Type: application/json
Authorization: Bearer <analyst-or-admin-token>

{
  "id": 12,
  "status": "acknowledged",
  "assignee": "soc-oncall",
  "note": "正在核对 WAF 命中与来源。"
}
```

`status` 为 `open` / `acknowledged` / `resolved`。`assignee` 与 `note` 可省略。成功返回更新后的告警。告警数据包括 `severity`、`type`、`title`、`ip`、`status`、`occurrences`、`last_seen`、`description`（事件 details 的 JSON 文本）。

## 封禁与白名单

```http
POST /api/ban
Authorization: Bearer <analyst-or-admin-token>

{"ip":"198.51.100.5","minutes":60,"reason":"人工研判"}
```

`minutes` 范围 1–525600；私有/回环/保留地址会被安全护栏拒绝。`POST /api/unban` 的 body 为 `{"ip":"198.51.100.5"}`。

```http
POST /api/allowlist
Authorization: Bearer <admin-token>

{"network":"10.10.0.0/16","note":"office egress"}
```

```http
POST /api/allowlist/remove
Authorization: Bearer <admin-token>

{"network":"10.10.0.0/16"}
```

添加白名单会立即解除落入该网段的 active ban；`0.0.0.0/0` 与 `::/0` 被拒绝。配置快照中的静态白名单不能在 API 中移除。

## 事件接入

```http
POST /api/ingest/events
Authorization: Bearer <ingest-or-admin-token>
Content-Type: application/json

{
  "source": "edr-agent-01",
  "events": [
    {
      "type": "auth.failure",
      "severity": "high",
      "ip": "203.0.113.77",
      "message": "SSH brute force detected",
      "details": {"user": "root", "attempts": 20}
    }
  ]
}
```

- `events` 为 1–100 条，请求体最多 128 KiB；
- `type` 必须符合 `[a-z0-9][a-z0-9_.-]{1,79}`；最终事件类型为 `ingest.<type>`；
- `severity` 为 `info` / `low` / `medium` / `high` / `critical`；
- `ip` 可选，必须为合法 IP；
- `details` 必须是小于 8 KiB 的 JSON 对象；
- 事件保存时自动附加 `source` 与 `ingest_actor`；
- 高危/严重事件自动进入告警队列并归并；
- 成功返回 `{"ok":true,"source":"…","accepted":1,"event_ids":[123]}`。

## 令牌管理与管理操作

```http
POST /api/tokens
Authorization: Bearer <admin-token>

{"name":"siem-connector","role":"viewer"}
```

只在这次响应中返回 `token`；请立即保存。`GET /api/tokens` 返回名称、前缀、角色、最近使用时间和状态，不返回明文/哈希。`POST /api/tokens/revoke` 接受 `{"id":3}`。

`POST /api/sync` 触发一次签名情报同步和验签，只有 admin 可调用。`POST /api/integrity/check` 触发主机完整性巡检。`POST /api/simulate` 只在 `demo` 模式开放，body 例如 `{"kind":"sqli"}`。

## 中心 / 节点接口

节点 Agent 使用节点令牌（不是 API token）访问 `/api/node/*`。节点令牌只能访问这四个路由；普通 API token 不能访问节点路由。第一次入网使用中心 `data_dir/node_enrollment_token` 的共享入网令牌。

### 入网

```http
POST /api/node/enroll
Authorization: Bearer <node_enrollment_token>
Content-Type: application/json

{
  "name": "edge-01",
  "hostname": "edge-01.corp.internal",
  "version": "0.3.0",
  "mode": "production",
  "sync_seconds": 10,
  "tags": ["node"]
}
```

返回一次性 `node_token`（只显示这一次；中心只保存哈希）与 `node_id`。该令牌写入节点 `data_dir/node_credentials.json`（600）。入网令牌无效返回 401；名称重复/字段错误返回 400。已经入网的节点不要重复调用入网，否则会创建新节点身份。

### 心跳

```http
POST /api/node/heartbeat
Authorization: Bearer <node_token>

{
  "version": "0.3.0",
  "hostname": "edge-01",
  "mode": "production",
  "heartbeat_seconds": 10,
  "summary": {
    "stats": {"requests_24h": 27, "blocked_24h": 13, "active_bans": 4},
    "threat": {"level": "calm", "label": "正常"},
    "integrity": {"status": "clean", "files": 8}
  }
}
```

更新 `last_seen_at` / `last_summary`；返回 `{"ok":true,"node_id","policy_revision","server_time"}`。心跳过期阈值：`max(30, min(300, 3 × heartbeat_seconds))`。被吊销节点的心跳在认证阶段即 401。

### 拉取策略

```http
GET /api/node/policy?known_revision=3
Authorization: Bearer <node_token>
```

若 `known_revision` 等于当前中心 revision，返回 `{"schema":1,"revision":3,"changed":false}`；否则返回完整快照：`bans`、`allowlist`、`rule_pack`、`rules_total`、`generated_at`。节点必须拒绝低于本地已应用 revision 的快照。快照中的白名单/封禁/规则是中心策略的一部分；节点本地 `manual`/`auto` 封禁不会被中心快照清除。

### 上报事件

```http
POST /api/node/events
Authorization: Bearer <node_token>

{
  "events": [{
    "node_event_id": 42,
    "ts": 1800000000.0,
    "layer": "outer_wall",
    "type": "request.blocked",
    "severity": "high",
    "ip": "203.0.113.66",
    "action": "block",
    "message": "拦截：SQL 注入特征：UNION SELECT",
    "details": {"rule_ids": ["core.sqli.union"]}
  }]
}
```

1–200 条，最多 256 KiB 请求体。`node_event_id` 是节点本地 event id；中心保存每节点 `last_event_id` 水位，id 不大于水位则跳过，因此同一批可以安全重试。中心以 `node_id` 存储事件并重新做告警归并（不同节点同 IP 不合并）。成功响应 `{"ok":true,"accepted":N,"duplicates":N,"event_ids":[...]}`。

### 节点管理（admin）

- `GET /api/nodes`：读取节点列表与 summary（viewer 也可）；
- `POST /api/nodes/revoke`：body `{"node_id":"nd_..."}`，admin only；立即让该节点令牌失效并标记 revoked；
- 节点入网令牌由 CLI 管理：`python -m citadel node-enrollment-token --config <center-config> [--rotate]`；
- `GET /api/auth/me` 对节点令牌也返回，但节点角色 `permissions` 全为 false；节点令牌访问任何其他 `/api/*` 返回 403。

## 指标

`GET /metrics` 使用 Prometheus 文本格式，无认证，内容包含：

- `citadel_up`；
- `citadel_requests_24h` / `citadel_blocked_24h`；
- `citadel_active_bans` / `citadel_risk_sources`；
- `citadel_events_total`；
- `citadel_alerts_open` / `citadel_alerts_acknowledged` / `citadel_alerts_resolved`；
- `citadel_rules_total` / `citadel_feed_version`；
- `citadel_integrity_files` / `citadel_integrity_changed`。
- `citadel_nodes_total` / `citadel_nodes_online` / `citadel_nodes_offline` / `citadel_nodes_revoked` / `citadel_policy_revision`。

指标由数据库/状态即时计算，属于 gauge 类型；适用于 Prometheus 抓取、告警和简单看板。

## 错误响应

所有 JSON 错误统一为类似：

```json
{"error":"bad_request","message":"不是合法的 IP 地址"}
```

`400` 参数/校验错误，`401` 缺失或无效令牌，`403` 角色不足，`404` 资源不存在或未封禁，`413` 请求体过大，`500` 内部错误（查看服务端日志）。响应带 `Cache-Control: no-store` 等安全头（静态资源另带 CSP）。
