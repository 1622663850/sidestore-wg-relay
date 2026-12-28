"""Validate only documented settings. Never interpolate unchecked input into nft."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, collapse_addresses

PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12",
                                  "192.168.0.0/16", "100.64.0.0/10")))


class Fault(Exception):
    """A safe code and diagnostic that may be written to logs."""

    def __init__(self, code: str, detail: str):
        self.code = code
        self.detail = detail
        super().__init__(f"{code} {detail}")


def require(ok, detail, code="CONFIG_INVALID"):
    if not ok:
        raise Fault(code, detail)


def address(text: str, label: str) -> IPv4Address:
    try:
        return IPv4Address(text)
    except ValueError:
        raise Fault("CONFIG_INVALID", f"{label} 必须是单个 IPv4 地址") from None


def interface(text: str, label: str) -> IPv4Interface:
    try:
        if not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", text):
            raise ValueError
        return IPv4Interface(text)
    except ValueError:
        raise Fault("CONFIG_INVALID", f"{label} 需要 IPv4 和前缀长度") from None


@dataclass(frozen=True)
class Settings:
    iface: str
    target: IPv4Address
    sources: tuple[IPv4Network, ...]
    node: IPv4Interface | None = None
    ifindex: int | None = None
    firewall: str = "auto"
    mss_limit: int | None = None
    mss: str = "auto"
    path: str = "forward"

    @classmethod
    def load(cls, env=None):
        env = os.environ if env is None else env
        iface = env.get("SS_INTERFACE", "")
        require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", iface)
                and iface not in ("lo", "all", "default"),
                "SS_INTERFACE 需填写已有 EasyTier 的 TUN 名称，运行 interfaces 可查看")
        require(env.get("SS_TARGET_IS_NODE", "0") == "0" and env.get("SS_MODE", "external") == "external",
                "仅支持共享已有 TUN，不支持旧版内置节点或同址模式")
        target = address(env.get("SS_TARGET", "10.7.0.1"), "SS_TARGET")
        require(any(target in n for n in PRIVATE), "SS_TARGET 只接受私网或 CGNAT 单地址")
        sources = []
        for item in env.get("SS_ALLOW", "").split(","):
            try:
                item = item.strip()
                if not re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", item):
                    raise ValueError
                subnet = IPv4Network(item, strict=True)
            except ValueError:
                raise Fault("CONFIG_INVALID", "SS_ALLOW 需要逗号分隔的手机虚拟 IPv4 或规范 CIDR") from None
            require(any(subnet.subnet_of(n) for n in PRIVATE), "SS_ALLOW 只接受私网或 CGNAT 地址")
            require(target not in subnet, "SS_ALLOW 应填写手机虚拟地址，不要包含回环目标")
            sources.append(subnet)
        firewall = env.get("SS_FIREWALL", "auto")
        require(firewall in ("auto", "off"), "SS_FIREWALL 仅支持 auto 或 off")
        mss = env.get("SS_MSS", "auto")
        require(mss in ("auto", "off"), "SS_MSS 仅支持 auto 或 off")
        path = env.get("SS_PATH", "forward")
        require(path in ("forward", "direct"), "SS_PATH 仅支持 forward 或 direct")
        cfg = cls(iface, target, tuple(collapse_addresses(sources)), firewall=firewall, mss=mss, path=path)
        if env.get("SS_NODE"):
            return cfg.bind(interface(env["SS_NODE"], "SS_NODE"))
        return cfg

    def bind(self, node: IPv4Interface, ifindex: int | None = None, *, mtu: int | None = None):
        """Scope grants to the existing TUN's real network. Never configure a node."""
        net = node.network
        require(any(net.subnet_of(n) for n in PRIVATE) and net.prefixlen <= 30
                and node.ip not in (net.network_address, net.broadcast_address),
                "TUN 需要私网或 CGNAT 的可用 IPv4，前缀最长 /30", "IFACE_ADDRESS")
        require(self.target not in net, "目标须在现有虚拟网段之外，不能占用节点或覆盖网段内地址",
                "ROUTE_CONFLICT")
        require(all(s.subnet_of(net) for s in self.sources),
                "SS_ALLOW 必须位于指定 TUN 的虚拟网段内", "PHONE_DENIED")
        sources = self.sources
        for ip in (node.ip, net.network_address, net.broadcast_address):
            single = IPv4Network((ip, 32))
            sources = [part for s in sources for part in
                       (s.address_exclude(single) if ip in s else (s,))]
        sources = tuple(collapse_addresses(sources))
        require(sources, "SS_ALLOW 没有可授权的手机地址")
        # MSS excludes the fixed IPv4/TCP headers. TCP handles its own options.
        if mtu is not None:
            require(type(mtu) is int and 68 <= mtu <= 65535,
                    "无法确定回程 TUN 的 IPv4 MTU", "IFACE_WAIT")
        limit = mtu - 40 if self.path == "forward" and self.mss == "auto" and mtu is not None else None
        return Settings(self.iface, self.target, sources, node, ifindex,
                        firewall=self.firewall, mss=self.mss, mss_limit=limit, path=self.path)

    def permits(self, ip: IPv4Address) -> bool:
        return any(ip in net for net in self.sources)


def check_phone(cfg: Settings, phone: str, reported: str | None, wifi: str | None,
                gateway: str | None, other_routes: list[str], device_ip: str | None = None) -> dict:
    """Offline aid for the LiveContainer 3.8.0 build. Does not query the iPhone."""
    require(cfg.node, "先检查已有 TUN 地址", "IFACE_ADDRESS")
    mobile = interface(phone, "--phone")
    require(cfg.permits(mobile.ip), "手机虚拟地址未授权", "PHONE_DENIED")
    endpoint = "check_on_device"
    if device_ip:
        require(address(device_ip, "--device-ip") == cfg.target,
                "手机显示的 Tunnel Peer IP / Device IP 与回环目标不一致", "ENDPOINT_MISMATCH")
        endpoint = "provided_match"
    elif reported:
        peer = address(reported, "--reported-peer")
        if peer == mobile.ip:
            base = int(mobile.network.network_address)
            derived = base + (2 if base + 1 == int(mobile.ip) else 1)
            require(derived < 2 ** 32, "无法推算对端，请读取手机 Health Check")
            peer = IPv4Address(derived)
        require(peer == cfg.target, f"此构建预计访问 {peer}，与回环目标不一致", "ENDPOINT_MISMATCH")
        endpoint = "predicted_match"
    require(cfg.target not in mobile.network,
            "手机把目标视为虚拟网段内地址，EasyTier 可能跳过代理", "ROUTE_CONFLICT")
    if wifi:
        wifi_net = interface(wifi, "--wifi").network
        require(cfg.target not in wifi_net and not cfg.node.network.overlaps(wifi_net),
                "Wi-Fi 网段与回环目标或 EasyTier 虚拟网段重叠", "WIFI_CONFLICT")
    if gateway:
        require(address(gateway, "--gateway") != cfg.target, "目标与 Wi-Fi 网关重合", "WIFI_CONFLICT")
    for route in other_routes:
        try:
            net = IPv4Network(route)
        except ValueError:
            raise Fault("CONFIG_INVALID", "--other-route 需要其他节点发布的规范 IPv4 CIDR") from None
        require(cfg.target not in net and cfg.node.ip not in net,
                "其他节点发布的网段包含目标或本节点", "ROUTE_CONFLICT")
    return {"phone_allowed": True, "endpoint": endpoint,
            "wifi_checked": bool(wifi and gateway), "other_routes_supplied": len(other_routes)}
