# 通过 FRP 接入 WireGuard 回环

适合运行回环容器的主机没有可直接访问的公网 UDP 入口，且已有可用的 frpc 和 frps 的场景。局域网直连或服务器本身能够接收公网 UDP 时，可跳过本页，直接看[手机配置](SHADOWROCKET.md)。

## 三处地址分别填什么

本文使用文档示例地址，部署时请替换为自己的值。

| 位置 | 示例 | 作用 |
| --- | --- | --- |
| 小火箭 WireGuard 服务器与端口 | `relay.example.org:51820` | frps 可达的公网域名和 `remotePort` |
| frpc 本地目标 | `192.0.2.10:51820` | Docker 宿主机的实际可达 IPv4 和 `WG_PORT` |
| SideStore Device IP | `10.7.0.1` | 隧道内固定回环目标，始终保持不变 |

## 1. 确认容器绑定

希望仅在特定本地地址发布时，在仓库的 `.env` 中设置以下两项。`WG_BIND_IP` 必须是运行 Docker 的主机已经拥有的地址。默认的 `0.0.0.0` 表示监听所有 IPv4 接口，不能作为 frpc 的目标地址。

```dotenv
WG_BIND_IP=192.0.2.10
WG_PORT=51820
```

按[快速部署](../README.md#快速部署)启动服务，用 `docker compose ps` 查看实际发布的 UDP 地址和端口。指定接口的地址如果通过 DHCP 获取，建议为它保留固定租约。

## 2. 配置 frpc

已有 FRP 管理面板时，一条 UDP 映射即可。类型选 **UDP**，本地 IP 填上表的宿主机地址，本地端口填 `51820`，远程端口填 `51820`，保存并应用。使用文件配置时，将下方条目合并到已有的 `frpc.toml`，保留原有的服务器连接、鉴权和其他代理。两种方式选一种。

```toml
[[proxies]]
name = "wg-loopback"
type = "udp"
localIP = "192.0.2.10"
localPort = 51820
remotePort = 51820
```

- 确认 frps 允许使用该端口，端口未被其他 UDP 服务占用，公网防火墙和安全组允许相应的 UDP 流量。
- 若 Docker 只在某个局域网 IP 发布端口，frpc 就要指向该地址。frpc 运行在独立容器中时，`127.0.0.1` 指向它自己。不要将 `localIP` 填成 `10.7.0.1` 或 WireGuard 的隧道地址。
- 同一个端口的 TCP 映射无法转发 WireGuard 的 UDP 数据。无需额外公开 TCP `51820`、`49152`、动态配对端口或 Docker 管理接口。

## 3. 设置手机入口并检查

若手机最初导入的是局域网入口，只需把 WireGuard 节点的服务器和端口改成 frps 的公网地址和远程 UDP 端口，保留密钥、手机地址、`AllowedIPs` 和 `10.7.0.1/32` 分流。不要将此节点串到普通 SSH 代理后面。

| 变更 | 同步修改 |
| --- | --- |
| 仅把公网端口改为 `51977` | frpc 的 `remotePort`、公网 UDP 放行、手机节点端口。容器不用重建 |
| 更换宿主机发布端口 | 修改 `WG_PORT` 和 frpc 的 `localPort`，在原目录运行 `docker compose up -d --wait --wait-timeout 100`。容器内固定为 `51820/udp` |
| 宿主机局域网 IP 改变 | 如果限定了 `WG_BIND_IP`，同步修改并重新创建容器。调整 frpc 的 `localIP` 和局域网直连节点 |

导出脚本使用 `WG_PORT` 生成手机配置。公网和本地端口不同时，记得将手机端口改成 `remotePort`。如果 `phone.conf` 已存在且参数不同，按[配置保护说明](../README.md#维护与数据保护)处理。

通过另一网络连接小火箭，在 SideStore 触发一次 Health Check，前后分别执行 `docker compose exec -T loopback python3 /app/relay.py status`。没有握手先查 UDP 链路。有握手但没有回环计数，再看[手机分流与故障排查](SHADOWROCKET.md#验收与故障排查)。

参考 [frp 代理配置字段](https://gofrp.org/zh-cn/docs/reference/proxy/) 和 [官方 UDP 映射示例](https://gofrp.org/zh-cn/docs/examples/dns/)。
