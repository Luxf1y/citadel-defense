# Security policy

## Reporting

请通过 GitHub 仓库的私密安全报告（Security → Report a vulnerability）联系维护者。
不要在公开 issue 中粘贴可利用细节、真实令牌、生产日志或客户 IP。请在报告中包含：影响版本、复现步骤、影响范围、最小 PoC。尽量在修复发布前保密。

本仓库目前是单维护者项目，不提供 24×7 的 SLA 或漏洞赏金。

## Scope and non-goals

Citadel 是一个本地/单中心多节点的主动防御网关与安全运营控制台。它**不**进行：

- 对外部目标的扫描、漏洞利用、暴力破解、DDoS 或任何形式的“反击”；
- 对攻击者 IP 的出站连接；
- 自动执行下载的规则/代码；
- 自动回滚被篡改的文件或自动改写主机防火墙主配置；
- 主机 EDR、网络流量深度检测、WAF 之外的完整应用安全测试。

“Active defense” 的事实边界是：本地入口的 WAF/限流/封禁、诱饵响应、完整性监测、告警、证据与可审计操作。

## Trust boundaries and hardening checklist

生产部署前请逐项确认：

- [ ] 使用 `mode=production`；不要在生产启用 `trust_client_ip_header`；
- [ ] 管理端只绑定 loopback 或放在 VPN / 身份感知代理后；不在公网直接暴露 8787；
- [ ] 只有真实代理 CIDR 才列入 `gateway.trusted_proxies`，否则来源 IP 可被伪造；
- [ ] 通过 TLS 终止代理对外提供网关，应用间连接最小化暴露；
- [ ] 替换所有 demo 凭据与密钥：`feeds/demo_private.pem` 是公开测试材料，不是秘密，也绝不能用于生产；
- [ ] 生产情报使用自己生成并离线保管的 Ed25519 私钥；只发布公钥；
- [ ] 数据目录、`admin_token`、SQLite、完整性基线的权限最小化（建议 700/600）；
- [ ] 配置 `beacon.webhook_url` 时使用 HTTPS 与受信任目标；不要把内部事件发给未审查的第三方；
- [ ] 对 `/metrics` 与 `/healthz` 做内网/VPN 访问控制，按需设置 Prometheus 抓取授权；
- [ ] 定期备份与恢复演练；限制 shell/文件系统权限；保持 Python 与 cryptography 更新；
- [ ] 为每条 API 令牌记录所有者与用途，定期审计 `last_used`，离职/停用即吊销；
- [ ] 如果使用可选 macOS PF 驱动，先 `dry_run` 观察，再按 `ops/macos/README.md` 手工启用；
- [ ] 控制台管理令牌轮换：`python -m citadel login-url --rotate` 会让旧会话失效。
- [ ] 中心的 `node_enrollment_token` 只给受控节点，放入文件权限 600；轮换后旧入网令牌立即失效（已入网节点仍用各自 node token）。
- [ ] 节点 `fleet.center_url` 使用 HTTPS 且 `verify_tls=true`；如果私有 CA，通过 `fleet.ca_file` 配置，不要关闭校验。
- [ ] 中心 8787 只允许节点与管理网络访问；中心不启动网关，不要误以为它自身在保护业务流量。
- [ ] 节点 `node_credentials.json` 为 600，不跨主机复制；节点被吊销后其 token 立即 401；吊销节点不会自动清除它本地已应用的策略。
- [ ] 中心下发的策略只覆盖封禁、白名单与 WAF 规则包；限流/诱饵/完整性/强制驱动等仍要逐节点配置与审计。

## Credentials and data

- 控制台管理员令牌保存在 `data_dir/admin_token`，权限为 600；
- API 令牌只保存 SHA-256 哈希，明文仅在创建时返回一次；
- 节点令牌同样只保存哈希（`nodes.token_hash`）；节点明文 token 在 `node_credentials.json`；共享入网令牌在 `node_enrollment_token`；
- 浏览器将控制台令牌存到当前 tab 的 `sessionStorage`；不要在共享浏览器中保持登录；
- 事件/证据中的 IP、UA、路径等可能是个人数据，请遵循你所在组织的保留和隐私要求；
- 不要把 `.citadel-data/`、`.env*`、真实 token、生产数据库提交到 Git。

## Known limitations

- 没有人员账号、SSO/OIDC、MFA、双人审批、租户隔离；人员访问靠管理员令牌，自动化靠最小权限 API 令牌与外围 VPN；
- 单中心 SQLite/单节点控制面，无内建高可用/跨区复制；不适合作为唯一防线承受未经评估的公网高流量；
- 无节点分组/灰度策略、远程命令通道、节点删除/重命名；节点本地自动封禁不会自动成为中心全员策略；
- 没有内置 TLS；必须前置可信的反向代理；
- 没有经过外部安全认证或渗透测试（本仓库也不声称 SOC 2/ISO 27001/等保合规）；
- PF 驱动只支持 macOS，默认关闭；Linux 主机级防火墙驱动不在本版本范围内；
- 规则基于正则，可能被输入编码/解析差异绕过；不要将 WAF 当作唯一控制。

## Security design notes

- **输入大小**：网关请求体默认 64 KiB；控制 API 默认 64 KiB，接入 API 128 KiB；超限返回 413；
- **鉴权**：任何 `/api/*`（除公共健康/指标）需要 Bearer；引导管理员令牌使用常量时间比较；角色每个请求都校验；
- **审计**：封禁/解封、白名单、情报、告警更新、令牌全部产生事件；完整性/情报事件在异常时会生成高危告警；
- **多节点**：节点入网用共享入网令牌；入网后换独立节点 token（仅存哈希）；节点 token 只能访问 `/api/node/*`，不能读控制台/普通 API。节点事件按每节点 `last_event_id` 水位幂等汇入；中心告警 fingerprint 包含 `node_id`；中心策略用递增 revision，节点拒绝旧版本和非法规则包；节点离线保留策略，恢复后续传。
- **安全响应头**：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、CSP（控制台页面仅允许 self 资源），API 带 `Cache-Control: no-store`；
- **安全护栏**：回环、私网、链路本地、组播等地址被禁止封禁；白名单优先；不允许网段的全集白名单；
- **代理头**：默认忽略 `X-Forwarded-*`；只有对等地址在 `gateway.trusted_proxies` 内时才解析 XFF，且从右向左取第一个非可信地址；
- **规则更新**：Ed25519 验签、SHA-256 文件哈希、版本防回滚、规则包校验、规则良性自测、事务写入。

发现上述描述与实现不一致时，请视为安全问题并私下报告。
