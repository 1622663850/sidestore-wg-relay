# SideStore WG Relay

用一个 Docker 容器提供 WireGuard 接入和 IPv4 回环。iPhone 上只运行小火箭（Shadowrocket），将 `10.7.0.1/32` 单独送入 WireGuard，日常上网继续使用原有节点和规则。

本项目只处理网络包。SideStore 的配对、签名和安装仍在手机端完成。服务器不需要 Apple 账号、证书、配对文件或 IPA。它不提供通用上网出口，也不包含 SideStore 或任何 iOS 客户端。

| 需要做的事 | 说明 |
| --- | --- |
| 有可达的 Linux 服务器，直接使用 UDP | [快速部署](#快速部署) |
| 服务器位于内网，已有 frp | [FRP 端口转发](docs/FRP.md) |
| 用小火箭同时保留日常代理和回环 | [节点导入与分流规则](docs/SHADOWROCKET.md) |
| 检查握手、回送和续签 | [验收与故障排查](docs/SHADOWROCKET.md#验收与故障排查) |

## 工作方式

```text
iPhone · Shadowrocket
  ├─ 10.7.0.1/32           → WireGuard → 可选的 FRP UDP 转发 → 回环容器 → 同一台 iPhone
  ├─ 两个 Anisette 域名     → 日常代理（按需启用）
  └─ 其他流量               → 原有分流规则
```

容器只接受一个已配置的 WireGuard 对端。内核在 `wg-ss` 的 nftables 入口交换源、目的 IPv4 地址，把包从原接口送回。其他隧道入站流量由独立规则丢弃。回环路径不需要宿主机网络模式、宿主机转发规则、额外的系统服务或 `/dev/net/tun` 挂载。

## 快速部署

需要 Linux 主机（amd64 或 arm64）、Docker Engine、Docker Compose v2.20 或更高版本。内核需支持 WireGuard、nf_tables、netdev ingress / egress 及 `nft_fwd_netdev`。建议使用具备这些功能的 Linux 6.1 或更新内核。源码构建需要访问 Docker Hub 和 Alpine 软件仓库。

### 1. 获取源码

```sh
git clone https://github.com/1622663850/sidestore-wg-relay.git
cd sidestore-wg-relay
```

容器默认在主机所有 IPv4 接口发布 UDP `51820`。如需指定本机地址或端口，首次部署前把 `.env.example` 复制为 `.env`，修改 `WG_BIND_IP` 和 `WG_PORT`。仅在防火墙上允许必要的 UDP 入口，不要公开设备配对端口或管理端口。

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `WG_BIND_IP` | `0.0.0.0` | Docker 发布端口使用的本机 IPv4，可限定到一块网卡的地址 |
| `WG_PORT` | `51820` | 宿主机 UDP 端口，容器内固定为 `51820/udp` |
| 隧道两端 | `10.233.91.1/24`、`10.233.91.2/32` | 服务端和手机的固定虚拟地址，部署前检查网段冲突 |
| 回环目标 | `10.7.0.1/32` | 唯一进入回环的目标。确保它没有被 Wi-Fi 网关或其他 VPN 占用 |

### 2. 启动并生成手机配置

把 `relay.example.org` 换成**手机实际能到达的服务器域名或 IPv4**，不要加协议、路径或端口。经 FRP 接入时使用 frps 的公网地址，详见 [FRP 示例](docs/FRP.md)。

```sh
sh deploy.sh relay.example.org
sh deploy.sh status
```

初次运行会构建镜像、启动服务，等待健康检查通过，然后将手机配置写入 `./secrets/wg/phone.conf`。导出不会在终端打印密钥。仅用受保护的方式将此文件传到目标 iPhone，切勿公开、上传在线转换网站或放入订阅。**不要传输 `keys.json`**。一份配置只给一台手机使用。

<details>
<summary>手动执行 Docker Compose 或使用已有离线镜像</summary>

如果不用脚本，可以从仓库根目录依次执行以下命令。先确认当前 Docker 主机没有另一个使用同一项目名的实例。

```sh
docker compose config -q
docker compose build loopback
docker compose up -d --no-build --wait --wait-timeout 100
docker compose exec -T loopback python3 /app/relay.py client relay.example.org
docker compose exec -T loopback python3 /app/relay.py status
```

默认使用源码构建的 `sidestore-wg-relay:1.0.0-source`。如果手头已有与 [images.txt](images.txt) 匹配的 `sidestore-wg-relay-1.0.0-linux-amd64.tar.gz` 或 `sidestore-wg-relay-1.0.0-linux-arm64.tar.gz`，放在仓库根目录再运行 `sh deploy.sh relay.example.org`。脚本发现本机架构对应的包时选用离线模式，导入前核对文件摘要，启动前核对镜像 ID。离线管理时保留对应的包，继续使用脚本。仓库本身不分发镜像和二进制文件。

</details>

### 3. 配置手机

在小火箭中导入手机配置，给 WireGuard 节点取名 `WG-Loopback`。首页的全局路由选**配置**，活动节点保持为日常上网节点。将下方片段合并到当前配置副本，规则放在私网直连和 `FINAL` 之前。已有同名配置段或包含路由时合并内容，避免覆盖原有规则。

```ini
[General]
tun-included-routes = 10.7.0.1/32

[Rule]
IP-CIDR,10.7.0.1/32,WG-Loopback,no-resolve
```

在 SideStore 的 **Settings → Connection Config** 中关闭 `Use Local VPN`，`Device IP` 填 `10.7.0.1` 并确认。RemotePair 端口优先自动发现。检查通过后实际刷新一个应用，并核对刷新结果和应用能否启动。

如需让 Anisette 域名走日常代理，或 `10.0.0.0/8` 已被整体排除，请按[完整分流说明](docs/SHADOWROCKET.md)配置。

## 维护与数据保护

| 操作 | 命令或说明 |
| --- | --- |
| 容器和端口 | `docker compose ps` |
| 握手与回环计数 | `sh deploy.sh status` |
| 最近的启动日志 | `docker compose logs --tail=30 loopback` |
| 停止项目并保留密钥 | `docker compose down` |
| 恢复或重新构建 | 在原目录使用原参数再次执行 `sh deploy.sh relay.example.org` |

- `./secrets/wg/keys.json` 含服务端和客户端私钥，`phone.conf` 含客户端私钥。使用支持 Linux 权限及硬链接的本地文件系统。私有目录为 `0700`，文件为 `0600`。升级前将 `secrets/` 和 `.env` 安全备份到仓库外。
- 只换公网域名或转发端口时，可直接修改手机节点的服务器和端口。重新导出不同配置前先安全备份并移开旧 `phone.conf`，保留 `keys.json`。脚本会拒绝覆盖不同的配置。若密钥泄露，请停止使用旧身份并更换双方密钥。
- 容器只授予 `NET_ADMIN`，根文件系统只读，使用 `restart: unless-stopped`。手动停止后需手动启动。遇到内核功能不足时，不要用特权模式或关闭主机防火墙来绕过。
- 请只在自己有权使用的设备和网络中部署。选用可信任的服务器，WireGuard 在服务器端解封装，回环流量会经过该主机。不要在 Issue 中粘贴密钥、订阅链接、配对资料、完整日志或可识别设备的截图。

## 开发与测试

无需第三方 Python 库。Python 3.10 及以上可运行单元测试，Linux 文件权限检查在非 POSIX 系统上跳过。

```sh
python3 -B -m unittest discover -s tests
```

`relay.py` 管理 WireGuard、导出和进程生命周期。`loopback/` 提供校验、规则生成和状态读取。服务入口固定走 `direct` 模式。测试覆盖授权范围、回环规则、密钥文件保护、健康检查和计数。单元测试不代替真实内核、手机配对或签名验收。

## 许可与致谢

项目代码以 [Apache License 2.0](LICENSE) 发布。回环规则参考 [taney/luci-app-sidestore-loopback](https://github.com/taney/luci-app-sidestore-loopback)，保留原作者署名及修改说明，见 [NOTICE](NOTICE)。Docker 构建时安装的第三方软件各自遵循其原有许可。本项目为独立社区项目。
