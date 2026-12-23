# Changelog

## v0.3.0 — 2026-12-23

### Added

- 多节点架构：`fleet.role=center` 的中心控制台不启动本地网关；`fleet.role=node` 的边缘节点运行本地网关 + NodeAgent；
- 节点注册、共享入网令牌、每节点独立令牌（哈希存储）、心跳、在线/离线/已吊销状态、节点吊销；
- 节点事件批量上报、按节点 `last_event_id` 水位幂等写入、`events`/`alerts` 的 `node_id`、按节点筛选告警/日志；
- 中心策略快照与 revision：`bans`、`allowlist`、`rule_pack` 统一下发；节点持久化最后快照、离线继续执行、旧 revision 拒绝；
- 新增中心“节点管理”视图、概览节点在线胶囊、节点 KPI、节点接入步骤、节点告警列；
- 新 CLI：`node-enrollment-token [--rotate]`、`nodes [--json]`；
- 新配置：`config.center.example.json`、`config.node.example.json`、`fleet.*` 配置解析与校验；
- 新文档：`docs/FLEET.md`、`docs/DEVELOPER_MANUAL.md`（开发功能手册），以及 API/部署/运营/架构/安全文档中的多节点章节；
- 中心 `/metrics` 新增 `citadel_nodes_total|online|offline|revoked`、`citadel_policy_revision`；
- 测试新增 `tests/test_fleet.py`（3 项），共 73 项。

### Changed

- `Runtime` 根据 role 跳过中心网关并启动 NodeAgent；
- SQLite 采用 additive migration，为旧库加 `events.node_id`、`events.node_event_id`、`alerts.node_id` 和 `nodes` 表；
- 中心手动封禁/中心 feed/白名单/规则变化自动 bump 策略 revision；
- 节点本地 `manual`/`auto` 封禁不被中心策略清除；中心 `source=center` 封禁可被中心快照 reconcile。

### Limitations

- 中心为单节点 SQLite，无 HA/PostgreSQL；无节点分组、灰度策略、远程升级/重启、节点删除/重命名 UI；
- 中心策略不包含限流阈值、诱饵路径、完整性路径等本地运行设置；
- 节点本地自动封禁不会自动成为全网策略；需值班人员在中心确认后手动/API 封禁；
- 人员账号、SSO/OIDC、MFA、双人审批与合规认证仍未包含。

## v0.2.0 — 2026-12-23

从演示型原型升级为生产化安全运营基线。

### Added

- 全区块重设计：白色 + 蓝色的现代安全运营台，7 个可操作视图（总览、告警处置、流量日志、封禁名单、策略与白名单、主机完整性、接入与集成）；
- 告警队列：高危事件自动生成告警，按类型 + IP 在 30 分钟窗口内聚合，支持待处理/已确认/已解决、负责人与备注；
- 控制台 API 令牌：`viewer` / `analyst` / `admin` / `ingest` 角色，哈希存储，一次显示明文，可吊销；
- `POST /api/ingest/events` 外部事件接入，高危事件自动进入告警；
- 持久化 IP/CIDR 白名单（添加时自动解除覆盖网段内的生效封禁，静态配置项不可在 UI 移除）；
- Prometheus `/metrics`、`/healthz`、`/readyz`；
- `gateway.trusted_proxies` 可信代理与安全的 `X-Forwarded-For` 解析；
- 配置支持 `${ENV_VAR}` / `${ENV_VAR:-default}` 替换；`control.allow_remote` 显式容器网络开关；
- 部署产物：`Dockerfile`、`compose.yaml`、`.dockerignore`、systemd 单元、Caddy 示例、`config.docker.json`、`deploy/config.production.example.json`；
- 文档：`docs/DEPLOYMENT.md`、`docs/OPERATIONS.md`、`docs/API.md`、`SECURITY.md`、本文件；
- 浏览器 UI 冒烟脚本改为覆盖新视图与告警抽屉；发布测试增至 70 项。

### Changed

- 控制台视觉由深色“古城防线”插画主题改为白/蓝运营台：左导航 + 顶栏 + KPI 卡 + 真实趋势图 + 告警队列表格；
- 事件消息与界面文案去除古风隐喻（城墙/护城河/烽火台等），使用边界防护、速率限制、诱饵检测、文件完整性等运营术语；
- 总览 `layer` 名称、告警威胁标签、交付文案现代化；
- 默认 `dry_run` 强制标签改为“网关层封禁（dry_run）”，避免被误解为演练专用；
- 发布脚本仍为“一次版本更新 = 一次测试后原子推送 main + tag”。

### Security

- API JSON 响应统一 `Cache-Control: no-store`；
- 新增白名单/令牌/告警操作全部进入事件审计；
- 阻止 `/0` 白名单、重名重放与越权管理操作；
- 原始管理员/API 令牌不会写入事件 details 或列表响应。

### Still not included

- 人员账号、SSO/OIDC、MFA、双人审批、租户隔离；
- PostgreSQL、多副本/高可用；
- Linux 主机级防火墙（nftables/iptables）驱动；
- 外部认证/渗透测试/合规认证的声明。

## v0.1.1 — 2026-12-23

- 加固发布流程，补充公开仓库链接与发布文档；修复代理环境下本地测试受到 HTTP 代理影响的问题。

## v0.1.0 — 2026-12-23

- 初始公开版本：六层本地主动防御原型、61 项测试、签名情报、诱饵、白名单、完整性、PF 可选驱动、VS Code 集成。
