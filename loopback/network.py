"""Read the existing Linux network namespace. No node, route or sysctl management."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network

from .config import Fault, Settings, interface, require
from .system import read_json, sysctl


def is_tun(link):
    info = link.get("linkinfo", {})
    return info.get("info_kind") == "tun" and info.get("info_data", {}).get("type") == "tun"


def tun_addresses(dev):
    rows = read_json("ip", "-j", "-4", "addr", "show", "dev", dev, code="IFACE_WAIT")
    return [f"{a['local']}/{a['prefixlen']}" for row in rows for a in row.get("addr_info", [])]


def interfaces():
    """List only TUN name, state, IPv4 and MTU. Do not guess which VPN owns it."""
    links = read_json("ip", "-j", "-d", "link", "show", code="LINK_READ_FAILED")
    return [{"interface": link["ifname"], "ipv4": tun_addresses(link["ifname"]),
             "up": {"UP", "LOWER_UP"}.issubset(link["flags"]), "mtu": link.get("mtu")}
            for link in links if is_tun(link)]


def forward_policy(*, strict=False):
    """Read the common iptables-nft base policy, never assume it is the final verdict."""
    try:
        data = read_json("nft", "-j", "list", "chain", "ip", "filter", "FORWARD",
                         code="POLICY_UNAVAILABLE", absent=True)
    except Fault:
        if strict:
            raise
        return "unknown"
    for item in (data or {}).get("nftables", []):
        chain = item.get("chain", {})
        if chain.get("hook") == "forward" and chain.get("policy") in ("accept", "drop"):
            return chain["policy"]
    return "unknown"


def local_routes(cfg: Settings):
    rows = read_json("ip", "-j", "-4", "route", "show", "table", "all", code="ROUTE_READ_FAILED")
    reverse = False
    for row in rows:
        require(row.get("gateway") != str(cfg.target), "网关与回环目标冲突", "ROUTE_CONFLICT")
        dst = row.get("dst", "default")
        if dst in ("default", "0.0.0.0/0"):
            continue
        net = IPv4Network(dst, strict=False)
        if row.get("dev") == cfg.iface:
            if cfg.target not in net:
                continue
            # A pre-existing direct /32 on this exact device can satisfy strict rp_filter.
            require(net.prefixlen == 32 and row.get("type", "unicast") == "unicast"
                    and not row.get("gateway") and not row.get("nexthops"),
                    "TUN 上存在覆盖目标的其他路由", "ROUTE_CONFLICT")
            reverse = True
        else:
            require(cfg.target not in net and cfg.node.ip not in net,
                    "目标或节点与本机地址、路由重叠", "ROUTE_CONFLICT")
    return reverse


def bind_interface(cfg: Settings, report: dict) -> Settings:
    dev = cfg.iface
    links = read_json("ip", "-j", "-d", "link", "show", code="LINK_READ_FAILED")
    link = next((x for x in links if x.get("ifname") == dev), None)
    require(link, f"等待 {dev} 出现，检查网络模式、接口名及原节点状态", "IFACE_WAIT")
    require(is_tun(link), f"{dev} 不是三层 TUN，拒绝在此接口应用规则", "NOT_TUN")
    require({"UP", "LOWER_UP"}.issubset(link["flags"]), f"等待 {dev} 连接", "IFACE_WAIT")
    report.update(ifindex=link["ifindex"], tun_mtu=link.get("mtu"))
    ips = tun_addresses(dev)
    require(ips, f"等待 {dev} 配置 IPv4", "IFACE_WAIT")
    require(len(ips) == 1, "指定 TUN 有多个 IPv4，无法唯一确认授权范围", "IFACE_ADDRESS")
    node = interface(ips[0], "TUN IPv4")
    require(cfg.node is None or node == cfg.node, "实际 TUN 地址或掩码与 SS_NODE 不符", "IFACE_ADDRESS")
    report["node"] = str(node)
    require(cfg.path == "direct" or cfg.mss == "off" or link.get("mtu") is not None,
            f"等待 {dev} 报告 MTU", "IFACE_WAIT")
    bound = cfg.bind(node, link["ifindex"], mtu=link.get("mtu"))
    report["tcp_mss_limit"] = bound.mss_limit
    return bound


def inspect_network(cfg: Settings, report: dict, source: IPv4Address | None = None):
    """Check scope and conflicts in both paths. Only routed reflection needs a FIB lookup."""
    require(cfg.node, "请先检查 TUN 地址", "IFACE_ADDRESS")
    dev = cfg.iface
    report["ip_forward"] = sysctl("ip_forward")
    for key in ("rp_filter", "send_redirects"):
        report[key] = max(sysctl(f"conf/{d}/{key}") for d in ("all", dev))
    if cfg.path == "forward":
        require(report["ip_forward"] == 1 and sysctl(f"conf/{dev}/forwarding") == 1,
                "需要当前网络命名空间和 TUN 均允许 IPv4 转发", "FORWARDING_OFF")
    report["target_route_on_tun"] = local_routes(cfg)
    source = source or cfg.sources[0].network_address
    require(cfg.permits(source), "检查地址不在授权范围", "PHONE_DENIED")
    if cfg.path == "direct":
        # The ingress verdict supplies the actual receiving ifindex. No IPv4 FIB lookup.
        report["return_device"] = dev
        return
    try:
        result = read_json("ip", "-j", "-4", "route", "get", str(source), "from", str(cfg.target),
                           "iif", dev, code="RETURN_ROUTE_FAILED")
    except Fault:
        if report["rp_filter"] == 1 and not report["target_route_on_tun"]:
            raise Fault("RETURN_ROUTE_FAILED", "严格 rp_filter 已启用，请核对目标 /32 到该 TUN 的反向路由和策略路由") from None
        raise
    require(result and result[0].get("dev") == dev and result[0].get("type", "unicast") == "unicast",
            "回程未指向同一 TUN，检查路由、反向路径过滤与策略路由", "RETURN_ROUTE_FAILED")
    report["return_device"] = dev
