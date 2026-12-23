# 部署指南

本文档给出 Citadel 单节点生产化部署的标准路径。它覆盖网关、控制台、反向代理、访问控制和可观测性；不是安全认证或合规审计的替代品。多主机部署（一个中心控制台 + 多台边缘节点）见 [FLEET.md](FLEET.md)：节点通过出站 HTTPS 连接中心，中心无需入站连接节点。

## 1. 部署拓扑

```text
Internet / VPN
      │  443/TLS
      ▼
  Caddy (or Nginx / cloud LB)
      │  127.0.0.1:8080
      ▼
Citadel Gateway ──────► 受保护应用（127.0.0.1:9000）
      │
      └─ WAF / 自动封禁 / 限流 / 诱饵 / 审计 / 告警 / 证据

管理员通过 VPN 或 SSH tunnel
      │
      ▼
Citadel Console（默认 127.0.0.1:8787） ── 告警处置 / 白名单 / API 令牌 / 指标
```

控制面默认只绑定 loopback。将它公开到不可信网络前，必须放在 TLS + 身份感知代理或 VPN 后面。网关应位于受保护应用之前，并确保上游可信地转发真实客户端 IP。

## 2. 本地试用（非容器）

要求 Python 3.9+。

```bash
git clone https://github.com/Luxf1y/citadel-defense.git
cd citadel-defense
./scripts/demo.sh
```

终端会打印一键登录链接。退出终端或按 `Ctrl+C` 会停止服务。演示使用内置站点 `demo_site/` 与 demo 签名密钥，**不用于真实业务保护**。

## 3. 容器化（单节点）

要求 Docker Engine 24+（含 `docker compose`）。

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f citadel
```

容器内服务监听 `0.0.0.0:8080/8787`，但 `compose.yaml` 只把它们映射到宿主机 `127.0.0.1`。读取一次性管理员令牌：

```bash
docker compose exec citadel cat /data/admin_token
```

打开 `http://127.0.0.1:8787` 登录。如果管理端在远端主机：

```bash
ssh -L 8787:127.0.0.1:8787 ssh://user@your-host
# 然后在本地浏览器打开 http://127.0.0.1:8787
```

默认 `config.docker.json`：

- 为容器内可访问而设置 `control.allow_remote=true`；安全边界由宿主端口映射和防火墙保证；
- `gateway.host=0.0.0.0`，`control.host=0.0.0.0`；
- 数据落入命名卷 `citadel-data`（`/data`）；
- 使用 demo 情报与 demo 站点，仅适合功能验证。

### 接入真实上游

Compose 通过环境变量配置上游，不需要改镜像：

```bash
CITADEL_UPSTREAM=http://host.docker.internal:9000 docker compose up -d --build
```

Linux 主机上 `host.docker.internal` 需要额外映射，或把上游放在同一 Docker 网络并以容器名访问。确认上游只监听可信网络，不要把 Citadel 的上游暴露为公网入口。

### 替换为正式证书与情报密钥

1. 用 `python3 scripts/generate_feed_keys.py` 生成独立的生产 Ed25519 密钥对，将私钥离线保管；
2. 把公钥挂载进容器或使用正式生产配置里的绝对路径；
3. 配置你的 HTTPS 签名情报清单地址；
4. 不要继续使用 `feeds/demo_private.pem` 与 demo 清单。

容器本身不提供 TLS。生产环境必须通过 Caddy/Nginx/云负载均衡终止 TLS；`deploy/caddy/Caddyfile.example` 是起点。

## 4. 主机部署（systemd）

以 `/opt/citadel` 为代码目录、系统用户 `citadel` 运行：

```bash
sudo useradd --system --home /opt/citadel --shell /usr/sbin/nologin citadel
sudo mkdir -p /opt/citadel
sudo rsync -a --delete ./ /opt/citadel/
sudo chown -R citadel:citadel /opt/citadel
cd /opt/citadel
sudo -u citadel python3 -m venv .venv
sudo -u citadel .venv/bin/pip install -r requirements.txt

sudo install -d -m 0750 -o root -g citadel /etc/citadel
sudo cp deploy/config.production.example.json /etc/citadel/config.json
# 编辑：data_dir、upstream、watch_paths、feeds、trusted_proxies、端口
sudo cp deploy/systemd/citadel.service /etc/systemd/system/citadel.service
sudo systemctl daemon-reload
sudo systemctl enable --now citadel
sudo systemctl status citadel
```

systemd 单元启用 `NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome`、私有 `/tmp` 与只允许写 `/var/lib/citadel`。如果修改了 `data_dir`，同步调整 `ReadWritePaths`。

检查：

```bash
curl -fsS http://127.0.0.1:8787/healthz | python3 -m json.tool
systemctl status citadel --no-pager
journalctl -u citadel -f
```

`data_dir` 中的 `admin_token` 由服务创建，权限应为 600；不要放进公开备份或工单。

## 5. 反向代理与真实客户端 IP

代理会改变 TCP 对端地址。必须显式配置可信代理，否则所有客户端的来源 IP 都是代理地址，封禁和限流会误伤：

```json
"gateway": {
  "trusted_proxies": ["127.0.0.1/32", "::1/128"],
  ...
}
```

规则：

- `gateway.trusted_proxies` 只填写你知道会转发 `X-Forwarded-For` 的代理地址/CIDR，不要填 `0.0.0.0/0`；
- 网关只接受来自上述可信代理的 `X-Forwarded-For`，并从右向左选择第一个非可信地址；
- `trust_client_ip_header` 只在 `demo` 模式下有效，生产配置保持 `false`；
- 控制台反向代理也不应直接暴露公网。建议使用 VPN / OIDC 代理 / IP allowlist；应用内令牌是最后一道 Authorization 校验，不是登录系统的替代品；
- 只代理 `console` 时，**不要**把 `/metrics` 与 `/healthz` 暴露给不可信公网。需要监控采集时建议从内网或通过 VPN 抓取。

Caddy 示例见 `deploy/caddy/Caddyfile.example`。它自动处理 TLS 与 `X-Forwarded-For`。确保 Caddy 到网关的连接源地址属于 `trusted_proxies`。

## 6. 配置参考

常用字段：

| 字段 | 推荐值 | 说明 |
|---|---|---|
| `mode` | `production` | `demo` 只用于本地演示 |
| `data_dir` | `/var/lib/citadel` 或 `/data` | SQLite、admin token、完整性基线 |
| `gateway.host` | `127.0.0.1`（主机部署）/ `0.0.0.0`（容器内） | 网关监听地址 |
| `gateway.port` | `8080` | 对外入口（由 TLS 代理前置） |
| `gateway.upstream` | `http://127.0.0.1:9000` | 受保护应用 |
| `gateway.trusted_proxies` | 仅真实代理 CIDR | 只信任这些源的转发头 |
| `control.host` | `127.0.0.1` | 默认限制控制面 |
| `control.allow_remote` | `false` | 只有容器内监听 `0.0.0.0` 时设为 `true`，且 `mode=production` |
| `feeds.enabled` | 按需 | 没有运维好的签名源时设为 `false` |
| `retention_days` | 30 | 事件保留天数 |
| `enforcement.mode` | `dry_run` | 默认只做网关层封禁；macOS PF 仅为可选功能 |

配置文件支持 `${ENV_VAR}` 与 `${ENV_VAR:-default}` 形式的环境变量替换。不要将密钥以明文写入仓库；`.env*` 已在 `.gitignore` 中忽略。

## 7. 控制面访问角色

控制台仍使用管理员令牌登录，令牌来自 `data_dir/admin_token`。自动化集成应使用控制台「接入与集成」中创建的最小权限 API 令牌：

| 角色 | 允许 |
|---|---|
| `viewer` | 读取总览、事件、告警、策略、完整性、情报状态 |
| `analyst` | `viewer` + 告警确认/解决、封禁/解封、完整性巡检、demo 演练 |
| `admin` | 全部 + 创建/吊销 API 令牌、修改白名单、同步情报 |
| `ingest` | 只允许 `POST /api/ingest/events` |
| `node` | 节点 Agent 令牌；只允许 `/api/node/*`（入网后的心跳、事件、策略） |

令牌以 SHA-256 哈希存储，明文只在创建时显示一次。吊销立即生效。它们是 API 凭据，不是人员账号系统；人员登录、SSO/OIDC、双人审批和细粒度租户隔离尚未包含在此版本中，详见 README 的“尚未包含”。

## 8. 监控与健康检查

公共端点（控制台端口，无认证）：

```bash
curl http://127.0.0.1:8787/healthz   # 进程与组件状态
curl http://127.0.0.1:8787/readyz    # 就绪检查
curl http://127.0.0.1:8787/metrics   # Prometheus 文本格式
```

`/metrics` 暴露：请求数、拦截数、活跃封禁、风险来源、事件总量、告警数量、规则数、情报版本、完整性文件数与变更标志。建议报警：

- `citadel_up == 0`
- `citadel_integrity_changed > 0`
- `citadel_alerts_open` 持续增长
- `citadel_blocked_24h` 突增或 `citadel_feed_version` 长期不变

容器镜像与 Compose 已配置健康检查。目前没有 PostgreSQL 或多副本高可用支持，默认 SQLite 单实例；不要假设它可以承受跨可用区的高并发控制面写入。

## 9. 备份与恢复

至少备份 `data_dir/citadel.db`、`integrity_baseline.json`、`admin_token`，以及 `/etc/citadel/config.json` 与自定义规则/公钥。数据库采用 WAL 模式，运行中请用 SQLite 在线备份 API（例如 `sqlite3 citadel.db ".backup '/backup/citadel.db'"`），不要在数据库持续写入时只复制单个 `.db` 文件。

仓库自带一个使用 SQLite 在线备份 API 的小脚本：

```bash
CITADEL_DATA_DIR=/var/lib/citadel ./scripts/backup.sh /backup/citadel-20261223
```

默认输出目录是仓库内的 `backups/`（已加入 `.gitignore`）；输出包含数据库一致性快照、管理员令牌与完整性基线，请按敏感凭据保管。

恢复流程（先停服务）：

```bash
sudo systemctl stop citadel
cp /backup/citadel.db /var/lib/citadel/citadel.db
# 也恢复 baseline 与 admin_token；检查属主
sudo chown citadel:citadel /var/lib/citadel/citadel.db
sudo systemctl start citadel
curl -fsS http://127.0.0.1:8787/healthz
```

## 10. 升级

1. 先备份；
2. 构建/拉取新版本，或更新 `/opt/citadel` 代码并 `pip install -r requirements.txt`；
3. 重启服务，检查 `/healthz`、`/metrics`、控制台总览；
4. 回滚前阅读 `CHANGELOG.md`，确认数据库 schema 的兼容性。

发布到 GitHub 使用 `./scripts/release.sh patch "说明"`，详见 `docs/RELEASING.md`。该脚本会跑全部测试后才 bump、tag 与推送。
