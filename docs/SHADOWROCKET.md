# 小火箭分流与 SideStore 续签

**全局路由选「配置」（按配置），活动节点选日常上网节点。** 专用 WireGuard 节点只负责 `10.7.0.1`。选择全局「代理」会让流量统一经过活动节点，导致回环和普通网络访问无法按规则分开。

## 1. 导入 WireGuard 节点

先完成[服务端部署](../README.md#快速部署)。通过私密渠道将 `secrets/wg/phone.conf` 传到一台 iPhone。在小火箭本机导入，或手动添加 WireGuard 类型节点。不使用在线转换或二维码网站。不要把 `keys.json` 传给客户端。

| 小火箭字段 | 取值 |
| --- | --- |
| 备注 | `WG-Loopback`，使用其他名称时同时替换规则中的策略名 |
| 服务器、端口 | `[Peer]` 的 `Endpoint`，域名和端口分开填写。使用 [FRP](FRP.md) 时填 frps 公网入口和远程 UDP 端口 |
| 本地 IP | `[Interface]` 的 `10.233.91.2/32`。只接受地址时填 `10.233.91.2` |
| 私钥 | `[Interface]` 的 `PrivateKey`，仅在手机本机使用 |
| 公钥 | `[Peer]` 的 `PublicKey` |
| AllowedIPs | `10.7.0.1/32`，不要扩到整个私网或默认路由 |
| MTU、保活 | `1280`、`25` 秒 |
| 代理通过 | 关闭，WireGuard 直接连接 UDP 入口 |

手机只开小火箭这一条 VPN。不要同时连接其他 VPN。如果「设置 → 其它」里有专用于本机回环的「包含路由 10.7.0.1/32」开关，验证远程回环时先关掉它。以下文本配置中的 TUN 包含路由仍需保留。

## 2. 合并规则

复制当前配置，在副本中编辑。下面的片段保留日常代理并为两个 Anisette 域名指定代理出口。如果原网络可以正常访问它们，可省略两条 `DOMAIN`。原有 `[General]` 和 `[Rule]` 段只合并内容，不重复添加段标题。

```ini
[General]
tun-included-routes = 10.7.0.1/32

[Rule]
IP-CIDR,10.7.0.1/32,WG-Loopback,no-resolve
DOMAIN,new.ani.sidestore.io,PROXY
DOMAIN,ani.sidestore.io,PROXY
```

1. 已有 `tun-included-routes` 时只追加 `10.7.0.1/32`，用逗号分隔。检查 `tun-excluded-routes` 是否覆盖目标，排除列表的处理见下方。
2. 将单地址规则放在私网直连、其他大网段和 `FINAL` 之前。保留原来的其他规则和 `FINAL`。如果界面只允许策略组，建立只含该 WG 节点的固定选择组并使用对应组名。
3. `PROXY` 应指向可正常上网的 Xray、SSH 等日常节点。两条域名规则要先于冲突的直连、拒绝或域名后缀规则。若已经由模块提供同样的代理规则，无需重复添加，同时避免启用相互冲突的直连模块。
4. 选中配置副本，保存并重连。可以在连接记录里核对 `10.7.0.1` 命中 WG，Anisette 请求在发生时命中日常代理。不要把 `0.0.0.0/0` 指向此回环服务。

<details>
<summary>仅当 tun-excluded-routes 已包含 10.0.0.0/8 时展开</summary>

若单独排除了 `10.7.0.1/32`，移除该项。如果排除了 `10.0.0.0/8`，用下面 24 段替换原行中这一个 `/8` 条目，保留其他条目。这组网段覆盖整个 `10.0.0.0/8`，唯独留下 `10.7.0.1` 交给小火箭。原来没有这个 `/8` 时，无需添加。

```text
10.0.0.0/14, 10.4.0.0/15, 10.6.0.0/16, 10.7.0.0/32, 10.7.0.2/31, 10.7.0.4/30, 10.7.0.8/29, 10.7.0.16/28, 10.7.0.32/27, 10.7.0.64/26, 10.7.0.128/25, 10.7.1.0/24, 10.7.2.0/23, 10.7.4.0/22, 10.7.8.0/21, 10.7.16.0/20, 10.7.32.0/19, 10.7.64.0/18, 10.7.128.0/17, 10.8.0.0/13, 10.16.0.0/12, 10.32.0.0/11, 10.64.0.0/10, 10.128.0.0/9
```

</details>

## 3. 配置 SideStore

在支持远程端点的 SideStore 或 LiveContainer 集成版中打开 **Settings → Connection Config**，关闭 `Use Local VPN`。把 `Remote Endpoint → Device IP` 设置为 `10.7.0.1`，点击 `Confirm`。在 Health Check 中确认 `Remote Server` 和相同的目标地址。

`RemotePair Port` 优先留空自动发现。如必须填写，以本机 Network Discovery 中 `_remotepairing._tcp.` 对应的实际值为准。`49152` 只是可能的值，`51820` 是 WireGuard 入口端口，两者不能互换。配对资料留在手机上。

## 验收与故障排查

1. 在部署目录运行 `docker compose exec -T loopback python3 /app/relay.py status` 记录基线。完整仓库也可以用 `sh deploy.sh status`。手机重新进入 Health Check，完成后再查一次状态。
2. 在同一 `table_handle` 下对比 `matched`、`forwarded`、`returned` 的包数增量，三者应同步增长，`denied` 和 `wrong_route` 不应增加。若表重建，应重新取基线。
3. 确认健康检查通过，再实际刷新一个应用，核对本次结果和有效期，打开应用验证。服务器计数无法单独证明签名完成。

| 现象 | 处理 |
| --- | --- |
| 网站测速超时 | 此 WG 节点只回送目标流量，普通网站测速不能判断它是否正常 |
| `ready=true`，`last_handshake_seconds_ago=null` | 容器自检通过但没有握手。核对入口域名、端口、UDP 防火墙、映射和节点身份 |
| 有握手，`matched` 不增加 | 可能只有保活。检查全局路由、当前配置、节点名、TUN 包含和排除项、手机地址及 AllowedIPs |
| 只有手动选中 WG 才能通过 | 将全局路由从「代理」改成「配置」，切回日常节点并重连 |
| 回送增长但 `tcp_synack` 没有增加 | 检查手机是否接收回送的入站连接，核对本机配对服务和端口 |
| `early eof` | 连接在读取完成前关闭，核对端点、配对服务和客户端日志，勿仅凭该提示重置配对 |
| Health Check 通过，续签报 `-1004` | 先查看失败域名。若为上述 Anisette 域名，检查日常代理出口与两条域名规则。其他域名需分别排查 |
| `Application Group … is not available (35)` | 属于签名时的应用组标识问题，可单独重试对应应用，持续失败时检查签名错误详情 |

恢复时选回原来的小火箭配置和活动节点，恢复原本的本机回环开关，停用本次新增的相关模块后重连。

界面可能随版本变化。参见 [Shadowrocket 社区手册](https://github.com/LOWERTOP/Shadowrocket/wiki/) 和 [WireGuard 官方说明](https://www.wireguard.com/#cryptokey-routing)。
