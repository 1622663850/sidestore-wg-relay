# SideStore WG Relay

[![构建与发布](https://github.com/1622663850/sidestore-wg-relay/actions/workflows/ghcr.yml/badge.svg?branch=main)](https://github.com/1622663850/sidestore-wg-relay/actions/workflows/ghcr.yml) · [GHCR 镜像](https://github.com/1622663850/sidestore-wg-relay/pkgs/container/sidestore-wg-relay) · [下载 compose.yaml](https://raw.githubusercontent.com/1622663850/sidestore-wg-relay/main/compose.yaml)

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

**只需 [compose.yaml](compose.yaml) 一份文件**。默认拉取 `ghcr.io/1622663850/sidestore-wg-relay:latest`，Docker 自动选择 `linux/amd64` 或 `linux/arm64`。可以直接将 YAML 导入支持 Compose 的管理面板，或按下面的命令部署。无需在目标主机编译源码。

需要 Linux 主机、Docker Engine、Docker Compose v2.20 或更高版本。内核需支持 WireGuard、nf_tables、netdev ingress / egress 及 `nft_fwd_netdev`。建议使用具备这些功能的 Linux 6.1 或更新内核。

### 1. 下载部署文件

首次安装时选择一个新的空目录。如果已有实例，请先看[更新与回退](#更新与回退)，不要在第二个目录重复启动同名项目。

```sh
mkdir sidestore-wg-relay && cd sidestore-wg-relay &&
curl -fsSL https://raw.githubusercontent.com/1622663850/sidestore-wg-relay/main/compose.yaml -o compose.yaml
```

容器默认在主机所有 IPv4 接口发布 UDP `51820`。如需指定本机地址、端口或镜像，在同目录创建 `.env`，可参考 [.env.example](.env.example)。仅在防火墙上允许必要的 UDP 入口，不要公开设备配对端口或管理端口。

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `WG_BIND_IP` | `0.0.0.0` | Docker 发布端口使用的本机 IPv4，可限定到一块网卡的地址 |
| `WG_PORT` | `51820` | 宿主机 UDP 端口，容器内固定为 `51820/udp` |
| `WG_RELAY_IMAGE` | `ghcr.io/1622663850/sidestore-wg-relay:latest` | 可改为指定的完整版本标签或多架构索引摘要 |
| 隧道两端 | `10.233.91.1/24`、`10.233.91.2/32` | 服务端和手机的固定虚拟地址，部署前检查网段冲突 |
| 回环目标 | `10.7.0.1/32` | 唯一进入回环的目标。确保它没有被 Wi-Fi 网关或其他 VPN 占用 |

### 2. 启动并生成手机配置

把 `relay.example.org` 换成**手机实际能到达的服务器域名或 IPv4**，不要加协议、路径或端口。经 FRP 接入时使用 frps 的公网地址，详见 [FRP 示例](docs/FRP.md)。

```sh
docker compose pull &&
docker compose up -d --wait --wait-timeout 100 &&
docker compose exec -T loopback python3 /app/relay.py client relay.example.org
docker compose exec -T loopback python3 /app/relay.py status
```

首次启动生成密钥，`client` 命令将手机配置写入 `./secrets/wg/phone.conf`。在管理面板部署时，容器健康后进入 `loopback` 的终端运行 `python3 /app/relay.py client relay.example.org`，同样要替换域名。导出不会在终端打印密钥。仅用受保护的方式将此文件传到目标 iPhone，切勿公开、上传在线转换网站或放入订阅。**不要传输 `keys.json`**。一份配置只给一台手机使用。

<details>
<summary>可选 · 完整源码、一键部署脚本和离线镜像</summary>

如果需要脚本管理，首次安装时改用下列步骤。已有实例请沿用原目录和 `secrets/`。

```sh
git clone https://github.com/1622663850/sidestore-wg-relay.git
cd sidestore-wg-relay
sh deploy.sh relay.example.org
sh deploy.sh status
```

- 默认拉取 GHCR 镜像。如需从源码构建，使用 `sh deploy.sh --build relay.example.org`，需要访问 Docker Hub 和 Alpine 软件仓库。本地构建使用独立标签 `sidestore-wg-relay:1.0.0-source`。
- 如已持有与 [images.txt](images.txt) 匹配的 `sidestore-wg-relay-1.0.0-linux-amd64.tar.gz` 或 `sidestore-wg-relay-1.0.0-linux-arm64.tar.gz`，放在仓库根目录。脚本未指定 `--build` 且检测到本机对应离线包时优先使用离线模式，保留导入前摘要和启动前镜像 ID 检查。
- 使用源码或离线模式时，后续继续用相同模式的脚本管理。直接执行 `docker compose up` 默认使用 GHCR 镜像。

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

## 更新与回退

使用 GHCR 时，在原部署目录运行以下命令。只拉取成功后再切换容器。保留 `secrets/`、`.env` 和原端口，入口没有改变时无需重新导入手机配置。

```sh
docker compose pull &&
docker compose up -d --wait --wait-timeout 100 &&
docker compose ps
```

`main` 的成功构建发布 `latest` 和 `sha-<提交前12位>`。推送 `vX.Y.Z` 的 Git 标签会额外发布 `X.Y.Z` 镜像标签，不会覆盖主分支的 `latest`。也可在 [Actions](https://github.com/1622663850/sidestore-wg-relay/actions/workflows/ghcr.yml) 选择 `main` 手动构建。拉取请求只测试，不发布。

要固定版本或回退，在 [GHCR 版本页](https://github.com/1622663850/sidestore-wg-relay/pkgs/container/sidestore-wg-relay/versions) 选取已发布的标签，把完整镜像名填入 `.env` 的 `WG_RELAY_IMAGE`，再执行上面的更新命令。也可用 `ghcr.io/1622663850/sidestore-wg-relay@sha256:<多架构索引摘要>` 固定内容。不要把单个架构的摘要用于另一种架构。

## 维护与数据保护

| 操作 | 命令或说明 |
| --- | --- |
| 容器和端口 | `docker compose ps` |
| 握手与回环计数 | `docker compose exec -T loopback python3 /app/relay.py status` |
| 最近的启动日志 | `docker compose logs --tail=30 loopback` |
| 停止项目并保留密钥 | `docker compose down` |
| 恢复容器 | 在原目录执行 `docker compose up -d --wait --wait-timeout 100` |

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
