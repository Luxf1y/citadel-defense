# 城防 Citadel — 架构与安全模型

## 1. 设计目标

城防是一个**本地运行的、可测试的、可逆的**分层主动防御 MVP：

- 把封禁决策放在最外层：活跃封禁名单在逐请求处理的一开始就生效。
- 把“主动”做实：风险评分达到阈值自动封禁、定时同步并验签情报、自动更新 WAF 规则、周期巡检文件完整性、推送到 Webhook。
- 用“古城的六层”组织心智：每一层有独立职责与可观测事件，而不是一个单体的 `if bad_ip`。
- 让每项动作有边界：不因封禁误伤控制面，不接受未验签的远程内容，不做任何外发“报复”。

它不是以下东西：不是杀毒引擎，不是 DDoS 清洗服务，不是对公网开放即可用的 WAF 商业替代品，也不执行漏洞利用。

## 2. 组件

| 组件 | 位置 | 职责 |
|---|---|---|
| 网关 | `citadel/gateway.py` | 监听受保护入口、解析请求、执行决策、返回 403/429/诱饵或代理上游 |
| 决策引擎 | `citadel/engine.py` | 逐请求执行：白名单 → 活跃封禁 → 令牌桶 → 诱饵 → WAF → 风险评分/自动封禁 |
| 规则引擎 | `citadel/rules.py` | 12 条不可覆盖的核心规则 + 签名情报包提供的声明式正则；编译与良性流量自检 |
| 安全策略 | `citadel/policy.py` | `BanPolicy` 地址护栏、`TokenBucketLimiter`、`RiskTracker` 滑动窗口 |
| 状态库 | `citadel/store.py` | SQLite 事件、封禁名册、情报版本、元数据（WAL 模式） |
| 情报更新 | `citadel/feeds.py` + `citadel/service.py` | Ed25519 验签、SHA-256 文件校验、单调版本防回滚、声明式规则白名单校验与原子应用 |
| 内墙 | `citadel/integrity.py` | 对配置目录做 SHA-256 基线，发现新增/删除/修改并产生高危事件 |
| 烽火台 | `citadel/beacon.py` | 轮询高危事件并批量投递 Webhook，带冷却与失败重试 |
| 封禁驱动 | `citadel/enforcement.py` | 默认 `dry_run`（仅网关层）；可选 `pf` 驱动只维护独立 PF 表 |
| 控制台 | `citadel/control.py` + `citadel/static/` | 仅 loopback 的管理 API、静态单页界面、演练接口 |
| 调度器 | `citadel/scheduler.py` | 周期情报同步、完整性检查、封禁同步、保留期清理 |
| 演练器 | `citadel/simulator.py` | 只向 `127.0.0.1` 网关发送训练流量，来源使用 RFC 5737/3849 文档地址 |

## 3. 请求流水线

```mermaid
sequenceDiagram
    participant C as 客户端（来源 IP）
    participant G as Citadel 网关
    participant E as 决策引擎
    participant S as SQLite 状态库
    participant U as 受保护上游 / 演示站

    C->>G: HTTP 请求
    G->>G: 读取上限内的 body、解析 URL、确认来源 IP
    alt 来源 IP 命中白名单
        E-->>G: allow（记录白名单）
    else 名册中存在生效封禁
        E->>S: 写 request.blocked 事件
        E-->>G: 403，外层城墙直接拦截
    else 令牌桶耗尽
        E->>S: 记录 request.throttled，风险 +15
        E->>E: 必要时自动封禁
        E-->>G: 429 + Retry-After
    else 路径命中诱饵
        E->>S: 记录 request.deceived，风险 +100
        E->>E: 自动封禁 + 清零风险与令牌桶
        E-->>G: 200 伪造响应（fake .env / fake 登录页）
    else WAF 命中
        E->>S: 记录 request.blocked + rule_ids + 脱敏证据
        E->>E: 风险分累计，必要时自动封禁
        E-->>G: 403（可带短 Tarpit 延迟）
    else 通过
        E->>S: 记录 request.allowed
        E-->>G: allow
    end
    G->>U: 允许时透传（或返回演示站/诱饵）
    U-->>G: 响应
    G-->>C: 加安全响应头后返回
```

> 在 `demo` 配置下，网关绑定 `127.0.0.1`，并只在来源套接字位于回环地址时接受 `X-Citadel-Client-IP`。这样演练可以为不同“虚构来源”分别累计风险，却不会把这个头暴露到非回环网络。`production` 配置强制该开关为关闭。

### 3.1 各层的触发与效果

| 层 | 触发 | 响应 | 风险/封禁 |
|---|---|---|---|
| 外墙 · 封禁名册 | 当前 IP 有未撤销、未过期的封禁 | HTTP 403 JSON | 下次请求直接拦截；不再进入后续层 |
| 护城河 · 令牌桶 | 每个来源独立令牌桶（默认容量 12、0.25 个/秒） | HTTP 429 + `Retry-After` | 每次 +15；可触发自动封禁 |
| 瓮城 · 诱饵 | 配置的诱饵路径，如 `/.env`、`/admin`、`/wp-login.php` | HTTP 200 + 纯虚构配置/登录页 | 每次 +100；基本一次触发封禁 |
| 外墙内侧 · WAF | 核心规则 + 签名规则包的正则命中 | HTTP 403 | 按规则分值累计（35–65/次） |
| 内墙 | 基线文件被增/删/改 | 无自动回滚；事件流高危告警 | 不改变请求路由；交给管理员研判 |
| 烽火台 | 新事件 | 控制台流 + 可选 Webhook | 不改变请求路由 |
| 帅帐 | 管理员/CLI/调度器动作 | 验签更新规则、封禁/解封、证据导出 | 审计留痕 |

WAF 检查 `path`、`query`、`body`、`user_agent`、`method`，并对 URL 编码最多解码两次后再匹配，以覆盖常见单/双重编码绕过。每个字段截断到 16 KB，匹配不执行任何下载内容。

### 3.2 自动封禁

- 阈值默认 `80`；窗口默认 `900` 秒（内存滑动窗口）。
- 达到阈值且 `auto_ban=true` 时，写入名册并记录 `ban.auto` 事件。
- 24 小时内重复自动封禁会令时长递增：`ban_minutes × 24h 内自动封禁次数`，上限 `max_ban_minutes`。
- 封禁后清零该 IP 的风险窗口与令牌桶，避免立即重复触发。
- 策略护栏：白名单、回环、链路本地、组播、未指定地址永远不封；生产环境拒绝所有非全局地址；演练模式仅额外放行 RFC 5737 / RFC 3849 文档地址。

## 4. 签名情报与自动规则更新

### 4.1 清单格式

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

1. 从 `feeds.manifest` 指定的本地路径或 HTTPS URL 读取，限制大小。
2. 去掉 `signature`，以排序键、无多余空格的 canonical JSON 对 Ed25519 签名验签。
3. 校验 `version` 是整数且不小于已应用版本（防回滚）。
4. 逐文件读取并核对 SHA-256，限制总大小与文件名（禁止路径分隔符）。
5. IP 条目只接受合法 IP 与 ISO 到期时间；规则只接受白名单字段、受限长度正则、1–100 分与受控 severity。
6. `validate_custom_pack` 会拒绝 `core.*` 保留 ID，且用内置良性样本和规则包可选的 `tests` 自测，避免新规则误杀正常流量。
7. 仍在 SQLite 事务中写入：封禁增量、规则快照、版本元数据、更新历史；出错则回滚到旧版本。

调度器每 `feeds.sync_seconds`（默认 300 秒）调用同一个流程。`demo` 中首次启动立即应用包内附带的版本。版本相同返回 `up_to_date`，不产生新事件。

### 4.2 人工解封与情报冲突

- 手动/自动封禁优先级高于情报：若同一 IP 已经生效，情报刷新不会覆盖它。
- 管理员解封会写入 `revoked_at`。**同一条仍在的情报不会在下次同步时把这个 IP 重新封禁**——人工的明确决定会保留，直到管理员再次手动封禁它。
- 如果情报移除了某 IP，`threat_feed` 来源的封禁会被置为到期（`feed_removed`）。

### 4.3 Demo 密钥说明

仓库内的 `feeds/demo_private.pem` 与 `feeds/demo_public.pem` **仅用于本地演练**。任何正式环境都必须用 `scripts/generate_feed_keys.py` 生成新密钥，把私钥离线保管，只把公钥路径配置给服务，并替换 `feeds/manifest.json` 与对应包。

## 5. 内墙完整性

- 监控路径来自 `integrity.watch_paths`；忽略常见缓存目录和 `.DS_Store`（可配置）。
- 基线保存绝对路径、SHA-256、大小与 `mtime_ns`；**不保存文件内容，不发送到情报源**。
- 每次巡检比较新增、删除、修改。相同变化集合只记录一次高危 `integrity.changed`，避免每 30 秒重复刷屏；`signature` 改变时再次告警。
- 内墙只读，不自动回滚；重建基线需要管理员显式执行 `python -m citadel integrity init`，因为错误的重建会接受已被篡改的状态。

## 6. 存储与调度

- SQLite：`events`、`bans`、`feed_history`、`meta`。WAL 模式、线程锁、`busy_timeout`。
- 状态目录默认 `.citadel-data/`，权限 700；控制台令牌 600，随机 256-bit，仅在首次需要时生成。
- 调度器以单个守护线程周期运行：情报同步、完整性检查、封禁驱动同步（15 秒）、Webhook 轮询（3 秒）、事件保留清理（每小时）。
- 事件默认保留 14 天。风险滑动窗口和令牌桶是内存状态，进程重启后清空；封禁名册、规则、基线、事件与情报版本持久化。

## 7. 控制面的边界

- 控制台永远绑定 loopback；远程运维建议 SSH 隧道，而不是把控制端口暴露公网。
- 所有 `/api/*` 都要 `Authorization: Bearer <admin_token>` 且用常量时间比较。令牌放在 URL fragment 时不会发到服务器，前端读取后会立即从地址栏和历史中清除。
- 静态页设置了较严格的 CSP（仅 `'self'` 脚本/样式），且所有动态数据在前端渲染前做 HTML 转义。
- 控制台只提供 JSON API，不提供任意配置写入接口；生产封禁驱动必须由管理员修改配置并重新启动。
- 管理 API 的请求体、网关 body、URL 长度、上游响应都有硬上限。

## 8. 已知边界

- 这是单进程 HTTP 网关，不支持 WebSocket、流式代理、HTTP/2 与大流量 DDoS 清洗。
- 风险窗口与令牌桶为内存状态，重启后归零；持久封禁不受影响。
- 演示站、控制台与接口未做 HTTPS；本地 `127.0.0.1` 使用可以接受，公网部署必须放在可信 TLS 终止/反向代理之后，并重新评估客户端 IP 的可信传递方式。
- PF 驱动在单元测试中用伪造 runner 校验命令与安全过滤；当前机器未启用 PF 联调。默认的网关层封禁与演练不需要该驱动。
- 不实现“打回去”的能力：不扫描外部目标、不执行漏洞利用、不发起 DDoS。主动反制是本地、可逆、可审计的封禁、诱捕、拖延、告警与取证。
