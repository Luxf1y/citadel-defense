# 运营手册

面向安全运营值班人员。目标是让日常动作可重复、可审计，并且不越过安全边界。

## 1. 首次上线

1. 用生产配置启动服务，完成健康检查与 TLS/代理配置；
2. `curl http://127.0.0.1:8787/healthz` 确认 `ok=true`；
3. 读取 `data_dir/admin_token`，通过可控渠道登录控制台；
4. 在「接入与集成」中为监控、EDR、自动化分别创建最小权限令牌，并为每条令牌记录所有者；
5. 在「策略与白名单」确认白名单条目（办公出口、可信监控、负载均衡地址），不要在生产放过不对应的测试地址；
6. 检查情报版本与签名公钥，关闭或替换 demo 情报；
7. 先观察 24–48 小时，根据误报调整阈值/白名单，再考虑启用主机防火墙（macOS PF）。

## 2. 日常值班：告警处置闭环

- **待处理**：新告警或重复事件重新开启。新告警按 `type + IP` 在 30 分钟内合并，`occurrences` 是合并次数，避免从一次扫描变成几十条重复告警。
- **已确认**：值班人员已经接手。填写负责人 `assignee`，例如 `soc-oncall`。
- **已解决**：完成研判/处置。备注里写结论、证据位置、是否解封或加入白名单。

操作流程：

1. 总览页看「待处理告警」或左侧「告警处置」；
2. 打开一条告警，查看严重级别、来源 IP、发生次数、最近发生、事件类型、来源层和原始 details；
3. 结合「流量日志」搜索该 IP 或规则 ID；
4. 在「封禁名单」查看 active ban；必要时在封禁名单执行「解封」；
5. 在「告警处置」抽屉里更新状态/负责人/备注并保存；
6. 如果是误报，先把它作为白名单添加，或调整 WAF 规则/阈值后再解决；
7. 需要外部证据时点击封禁条目的「证据」下载 JSON（仅含截断/脱敏摘要，不含令牌与完整凭据）。

### 风险分级建议

| 级别 | 示例 | 初始动作 |
|---|---|---|
| 严重 critical | 文件完整性变化、核心规则 | 立即研判，必要时隔离主机/下线入口 |
| 高危 high | WAF 拦截、自动封禁、外部接入高危事件、情报被拒 | 15 分钟内确认；检查是否重复 |
| 中危 medium | 手动封禁、策略更新、令牌创建/吊销、情报应用 | 上班时间内复核 |
| 低危/信息 | 正常放行、系统启动、巡检正常 | 观察，不需要逐条处理 |

自动生成的告警类型包括：`ban.auto`、`request.blocked`（高危/严重）、`request.deceived`、`integrity.changed`、`feed.rejected`、`system.enforcement_error`、`beacon.failed`、`upstream.error`，以及所有高危/严重 `ingest.*` 事件。

## 3. 封禁与白名单

### 手动封禁

控制台「封禁名单」→ 填 IP、时长（1–525600 分钟）、原因 → 添加。后端仍会走保护护栏：

- 回环、私网、链路本地、组播等永远不允许封禁；
- `demo` 模式允许 RFC 5737 文档地址，方便演练；
- 每次手动封禁会记录 `ban.manual` 事件并触发系统封禁同步。

### 解封

对 active ban 点「解封」。该操作会写 `ban.revoked` 审计事件。已被人工解封的 IP 不会再被同一情报条目自动封禁（情报条目的 sticky 语义）；需要重新封禁请用「手动封禁」并记录原因。

### 白名单

「策略与白名单」→ 添加 IP 或 CIDR + 备注。行为：

- 白名单优先于封禁、自动封禁与 WAF；
- 添加一个网段会立即解除该网段内所有 active ban，并写审计；
- 来自配置文件的静态白名单不能在控制台移除；
- 不允许 `0.0.0.0/0` 或 `::/0`，避免一键绕过全部防护；
- 修改白名单需要 `admin` 角色令牌（控制台管理员默认是 admin）。

误配白名单是常见风险。上线前确认来源和备注，定期复核。

## 4. WAF、规则与情报

- WAF 规则来自核心规则 + 签名规则包；控制台「WAF 规则」可展开查看 pattern、fields、score、severity；
- 情报同步：总览右上「同步情报」或策略页「立即同步并验签」。步骤为 Ed25519 验签、SHA-256 文件哈希、版本防回滚、规则良性自测、事务应用；
- 拒绝时会出现 `feed.rejected` 高危告警与事件，原规则/旧版本继续生效；
- 情报只接受新的版本号，回滚会拒绝；
- 演示密钥 `feeds/demo_private.pem` 是公开测试材料。生产必须生成并离线保存新的 Ed25519 私钥，只把公钥交给 Citadel；
- 规则与情报的具体字段/签名格式见 `docs/ARCHITECTURE.md` 与 `feeds/README.md`。

## 5. 外部事件接入

为每条外部 Agent/连接器创建 `ingest` 角色令牌，示例：

```bash
curl -sS -X POST "http://127.0.0.1:8787/api/ingest/events" \
  -H "Authorization: Bearer $CITADEL_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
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
  }'
```

约束：

- `events` 为 1–100 条对象的数组，总请求体上限 128 KiB；
- `type` 接受 `[a-z0-9][a-z0-9_.-]{1,79}`；系统会存为 `ingest.<type>`；
- `severity` 为 `info/low/medium/high/critical`；
- IP 可选但必须是合法地址；`details` 必须是 <8 KiB 的 JSON 对象；
- 每条事件带 `source` 与 `ingest_actor`，高危/严重事件自动进入告警队列。

批量/压缩/消息队列目前没有内建；不要在单次请求中塞入超过 100 条。需要更高吞吐时，让上游 SIEM/消息队列自行聚合后调用。

## 6. API 令牌与权限

| 操作 | viewer | analyst | admin | ingest |
|---|:---:|:---:|:---:|:---:|
| 读取全部运营数据 | ✅ | ✅ | ✅ | — |
| 查看 /api/auth/me | ✅ | ✅ | ✅ | ✅ |
| 告警更新、封禁/解封、完整性巡检、demo 演练 | — | ✅ | ✅ | — |
| 同步情报、白名单增删、令牌创建/吊销 | — | — | ✅ | — |
| POST /api/ingest/events | — | — | ✅ | ✅ |

注意：

- admin 的 bootstrap token（`admin_token` 文件）始终是 admin 权限，不能通过界面吊销；轮换它用 `python -m citadel login-url --rotate`（会让旧会话失效）；
- API 令牌明文只在创建时显示，离开页面后无法再查看，请当场保存到密码管理器/Secrets Manager；
- 定期检查「最近使用时间」，吊销离职人员或不再使用的集成令牌；
- `viewer` 不能读取 `/api/tokens`；
- 目前没有人员账号、SSO/OIDC、MFA、双人审批或租户隔离，API 令牌不等于完整 IAM。生产使用时应把控制台放进 VPN/身份感知代理，并由组织 IAM 进行访问控制。

## 7. 完整性巡检

- `integrity.watch_paths` 中的文件在启动时建立基线；之后按下发周期检查；
- 检测到新增/删除/修改会生成 critical 告警/事件，但**不会**自动回滚，也不会自动执行任何被监控文件；
- 确认变更可信后再用 CLI 重建基线（需要管理员在主机上操作）：

  ```bash
  .venv/bin/python -m citadel integrity init
  ```

- 若基线文件本身丢失或损坏，需从备份恢复或重新立项。

## 8. 证据导出

- 控制台：封禁名单里点某 IP 的「证据」→ 下载 JSON；
- CLI：`python -m citadel evidence <IP> --out evidence.json`；
- 内容含截断/脱敏的请求摘要、当前封禁状态、导出时间；不包含 admin token 或完整凭据。

不要将原始事件导出文件交给未经授权的人；其中 IP、User-Agent、路径等也可能包含个人数据。

## 9. 监控与备份

- 采集 `/metrics`；至少对 `citadel_up`、`citadel_integrity_changed`、`citadel_alerts_open` 设告警；
- 备份 `citadel.db` 使用 SQLite 在线备份 API，不只是 `cp` WAL 数据库；
- 同时备份 `admin_token`、`integrity_baseline.json`、配置文件和自定义规则包；
- 定期演练恢复：停服务→替换数据→启动→healthz→登录→抽查看板。

## 10. 常见问题

| 现象 | 处理 |
|---|---|
| 所有客户端 IP 都是代理地址 | 在 `gateway.trusted_proxies` 加入真实代理 CIDR；确认代理会写 XFF |
| 401 | 管理端 token 过期/错用；确认 `Authorization: Bearer`；bootstrap token 是否会因 `login-url --rotate` 已失效 |
| 403 | 令牌角色不足，或触发了保护护栏/封禁；查看响应 `message` 与流量日志 |
| 502/504 | 网关上游不可用或超时；看 `upstream.error` 事件与上游健康；是否误配 `gateway.upstream` |
| 413 | API 请求体超过上限（默认为 JSON 接入口 128 KiB，其余 64 KiB） |
| 情报同步被拒 | 查看 `feed.rejected` 告警 details；检查签名、版本是否回退、规则包校验 |
| 控制台打不开 | 是否只绑定 127.0.0.1；用 SSH tunnel；检查 systemd/端口/健康检查 |
| 系统级封禁未生效 | 默认 `enforcement.mode=dry_run` 只做网关层封禁；PF 需手动安装/root 开启 |

## 11. 安全边界（必须保留）

- 不发起任何对外的扫描、漏洞利用、DDoS、暴力破解或反制流量；
- 不把攻击者的 IP 用于任何出站连接；
- 不自动执行下载的规则/代码；规则是声明式正则，经过校验；
- 不自动修改主机防火墙主配置或覆盖文件；
- 所有封禁/解封/白名单/令牌操作都要留审计事件。

## 12. 中心 + 节点值班

- 在中心左侧「节点管理」查看在线/离线/等待心跳/已吊销、最近心跳、节点本地态势、事件与告警计数；告警页与流量页可以用“全部节点”下拉筛选某个节点；
- 节点持续离线前，本地网关仍按最后一份 `fleet_center_policy` 执行，事件会缓存在本地 SQLite，恢复后按水位补传到中心。在线阈值是 `max(30, min(300, 3 × heartbeat_seconds))`；
- 中心手动封禁、白名单和 WAF 规则包通过递增 revision 下发到所有节点。节点本地自动封禁不会自动变中心策略；要“一处发现、全网封禁”，由值班人员在中心确认后执行 `ban_ip`；
- 中心告警的确认/解决只改变中心队列状态，不会反向修改节点本地告警状态或节点策略；需要执行动作时用中心封禁/白名单；
- 吊销节点会让它的节点令牌立即 401，但**不会关闭节点正在运行的本地网关**。如果怀疑节点失陷，还要在节点主机隔离/停止服务并保留本地证据；
- 节点入网使用共享 `node_enrollment_token`。出现异常节点时只吊销节点自己的 token，不要扩散入网 token；如认为入网 token 泄露，用 CLI `--rotate` 轮换；
- 节点离线时不要删除其 `node_credentials.json` 或清空节点 DB（会丢水位）。重装节点前先吊销旧节点，并使用新的节点名重新入网；
- 中心数据库是策略/告警/节点的汇总点，但节点本地自动封禁列表与本地规则仍在各节点 SQLite。备份时中心与节点各自备份。
