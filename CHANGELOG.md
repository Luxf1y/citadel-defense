# Changelog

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
