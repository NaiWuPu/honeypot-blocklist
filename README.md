# 🍯 Honeypot IP Blocklist

从一台真实在跑的 SSH 蜜罐（22 端口）+ sshd 日志里，每天聚合出的扫描 / 爆破源 IP 黑名单。

不是"听说某个 IP 坏"，是**这个 IP 真的在我这台机器上敲过用户名和口令**。

## 数据

- 来源：paramiko 假 SSH（22 端口，真实握手，记录口令）+ 本机 sshd 日志
- 窗口：最近 30 天
- 当前条目：见 `dist/STATS.md`
- 每个 IP 带：评分、置信度、国家/ASN、事件数、认证次数、是否拿到过 shell、常用用户名、过期时间

## 文件

| 文件 | 说明 |
|---|---|
| `dist/blocklist.txt` | 评分后的纯 IP，一行一个，直接给 ipset / 防火墙 |
| `dist/observed.txt` | 所有被观测到发起认证的 IP（未评分，仅参考） |
| `dist/blocklist.json` | 带元数据，适合程序消费 |
| `dist/blocklist.csv` | 表格 |
| `dist/blocklist.ipset` | `ipset restore` 格式 |
| `dist/STATS.md` | 本次生成的统计 |

## 评分

- 认证尝试次数（对数加权）
- 是否进入过假 shell / 执行过命令（权重最高）
- 不同用户名数量
- 最近 24 小时是否活跃

`high` ≥ 70，`medium` 45–69，低于 45 不发布。条目自带 `expires_at`（最后出现 + 30 天），过期请自行清理。

## 用法

### ipset + iptables（推荐，带 TTL）

```bash
curl -fsSL https://raw.githubusercontent.com/<you>/honeypot-blocklist/main/dist/blocklist.ipset -o blocklist.ipset
ipset create honeyblock hash:ip timeout 86400 -exist
ipset restore -exist < blocklist.ipset
iptables -I INPUT 1 -m set --match-set honeyblock src -m conntrack --ctstate NEW -j DROP
```

本仓库里的 `apply.sh` 会做同样的事，并支持 `whitelist.txt` 和 `DRY_RUN=1`。

### nftables

```bash
nft add set inet filter honeyblock '{ type ipv4_addr; flags timeout; }'
while read -r ip; do nft add element inet filter honeyblock "{ $ip timeout 24h }"; done < dist/blocklist.txt
nft add rule inet filter input ip saddr @honeyblock counter drop
```

### 订阅地址

GitHub raw：

```
https://raw.githubusercontent.com/NaiWuPu/honeypot-blocklist/main/dist/blocklist.txt
```

国内访问 raw 可能被墙，用 jsDelivr 镜像：

```
https://cdn.jsdelivr.net/gh/NaiWuPu/honeypot-blocklist@main/dist/blocklist.txt
```

## 自动更新

服务器上的 `honeypot-blocklist.timer` 每天 04:17 重新生成并应用，`push.sh` 提交并推送。
本机到 `github.com:443` 被墙，Git 走 `ssh.github.com:443`（部署密钥）；API 发布可用 `publish_api.py`。

## 误封 & 免责

- 共享出口（CGNAT、公司 NAT、云厂商共享 IP）可能误伤，请结合 `score` / `confidence` 和 `expires_at` 使用。
- 数据只代表"该 IP 对本蜜罐发起过连接/认证"，不代表归属者本人。
- 封禁前请先用自己的白名单绕开：`whitelist.txt`。
- 本仓库按 CC0 发布，不提供任何担保。

## License

CC0 1.0
