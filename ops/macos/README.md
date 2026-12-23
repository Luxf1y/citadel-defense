# 可选的 macOS PF 入站封禁

默认的 `demo` 配置使用 `enforcement.mode = "dry_run"`：封禁在 Citadel 网关层立即生效，但**不会改动 macOS 内核防火墙**。这是为了安全，也足以完成本地演练。

如果要在生产网关上同时让 macOS PF 丢弃来自封禁 IP 的入站流量，可按下面步骤手动接入。我没有在本机自动启用它，也不会自动修改 `/etc/pf.conf`。

## 前提

- 你了解 PF、路由与管理权限的风险。
- Citadel 以 root 运行：`sudo .venv/bin/python -m citadel serve --config config.production.json`。
- 生产配置中 `enforcement.mode` 为 `pf`，且 payload 里只放公网地址。驱动会在应用前再次过滤，私网、回环、文档地址等不会被写入表。

## 人工安装 anchor

先备份主配置，再检查现有规则集：

```bash
sudo cp /etc/pf.conf "/etc/pf.conf.backup.$(date +%Y%m%d%H%M%S)"
sudo cp ops/macos/com.citadel /etc/pf.anchors/com.citadel
cat ops/macos/pf-snippet.conf
```

用编辑器把这两行**追加**到 `/etc/pf.conf` 的现有 Apple anchor 之后：

```
anchor "com.citadel"
load anchor "com.citadel" from "/etc/pf.anchors/com.citadel"
```

然后先做语法检查，再加载：

```bash
sudo pfctl -nf /etc/pf.conf
sudo pfctl -f /etc/pf.conf
sudo pfctl -a com.citadel -s rules
```

确认主规则集已经引用该 anchor：

```bash
python -m citadel enforcement-check
```

当 Citadel 以 root 启动并成功预检后，它每 15 秒以及每次封禁/解封后都会调用：

```bash
sudo pfctl -a com.citadel -t citadel_blocklist -T replace -f -
```

把当前活跃、通过安全护栏的公网 IP 写入 `citadel_blocklist`。规则只有：

```
block drop in quick from <citadel_blocklist> to any
```

它只丢弃**入站**流量，不拦出站连接，不会向第三方发包。

## 回退

```bash
sudo pfctl -a com.citadel -t citadel_blocklist -T flush
```

再从 `/etc/pf.conf` 删除上面两行（或恢复备份）并执行 `sudo pfctl -f /etc/pf.conf`，最后删除 `/etc/pf.anchors/com.citadel`。

## 边界

- 该驱动只负责维护独立的 PF 表，**不会**写 `/etc/pf.conf`、不会更改主规则集。
- 如果主规则集没有引用 anchor、不是 root、`pfctl` 不存在或表尚未加载，驱动会记录 `system.enforcement_error`，不会假装已经生效。
- `demo` 配置拒绝了 `pf` 的自动演练；PF 路径需要管理员主动配置。本仓库单元测试用伪造 runner 验证了参数构造与结果处理，但当前机器未启用 PF 联调。
