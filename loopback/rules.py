"""Adapted from Taney Dich / Grok Bot's OpenWrt init script, Apache-2.0.
The extra filters, ownership, counters and lifecycle are specific to this port.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from .config import Fault, Settings, require
from .system import execute, read_json

TABLE = "ss_et_loopback"
OWNER = "ss-et-loop/v2/"
HOOKS = {"reflect_in": ("prerouting", -350), "reflect_forward": ("forward", 10),
         "reflect_out": ("postrouting", 300)}
DIRECT_HOOKS = {"reflect_in": ("ingress", 300), "reflect_same": (None, None),
                "reflect_out": ("egress", 300)}
TCP_FILTERS = {
    "tcp": "meta l4proto tcp",
    "tcp_syn": "tcp flags & (syn | ack) == syn",
    "tcp_synack": "tcp flags & (syn | ack) == (syn | ack)",
    "tcp_fin": "tcp flags & fin == fin",
    "tcp_rst": "tcp flags & rst == rst",
}
COUNTERS = ("matched", "denied", "wrong_route", "forwarded", *TCP_FILTERS, "returned")
DIRECT_COUNTERS = ("matched", "denied", *TCP_FILTERS, "forwarded", "wrong_route", "returned")
MSS_COUNTER = "mss_clamped"


def rules(cfg: Settings) -> tuple[str, str]:
    require(cfg.node and type(cfg.ifindex) is int and cfg.ifindex > 0,
            "规则必须关联已核对的 TUN 地址及接口编号", "IFACE_WAIT")
    dev = f'"{cfg.iface}"'
    ingress = f"iif {cfg.ifindex} iifname {dev}"
    target = cfg.target
    allow = ", ".join(str(s) for s in cfg.sources)
    phones = f"""    set phones {{
        type ipv4_addr; flags interval;
        elements = {{ {allow} }};
    }}"""
    if cfg.path == "direct":
        # Use the plain netdev device verdict, never the "fwd ip to" next-hop form.
        # A terminal drop also contains a failed address write in the private chain.
        # Noninitial fragments do not carry TCP flags. Write just the two IPv4
        # words (bit offsets 96 and 128). Their sum is invariant, including in
        # the TCP/UDP pseudo-header. A typed IP rewrite may require a complete
        # transport header, unavailable on short fragments.
        signals = "".join(f'\n        ip frag-off & 0x1fff == 0 {test} counter comment "sslb:{name}"'
                          if name != "tcp" else f'\n        {test} counter comment "sslb:tcp"'
                          for name, test in TCP_FILTERS.items())
        body = f"""{phones}
    chain reflect_in {{
        type filter hook ingress device {dev} priority 300; policy accept;
        {ingress} ip daddr {target} ip saddr @phones counter goto reflect_same comment "sslb:matched"
        {ingress} ip daddr {target} counter drop comment "sslb:denied"
    }}
    chain reflect_same {{{signals}
        {ingress} @nh,128,32 set @nh,96,32 @nh,96,32 set 0x{int(target):08x} counter fwd to meta iif comment "sslb:forwarded"
        counter drop comment "sslb:wrong_route"
    }}
    chain reflect_out {{
        type filter hook egress device {dev} priority 300; policy accept;
        oif {cfg.ifindex} oifname {dev} ip saddr {target} ip daddr @phones counter comment "sslb:returned"
    }}"""
        return _table("netdev", body)
    # An explicitly reserved /32 is never forwarded to the physical default gateway.
    # No port, mark or per-flow mapping is involved in the address swap.
    reflected = f"ip saddr {target} ip daddr @phones ct state untracked"
    same_tun = f"{ingress} {reflected} oif {cfg.ifindex} oifname {dev}"
    signals = "".join(f'\n        {same_tun} {test} counter comment "sslb:{name}"'
                      for name, test in TCP_FILTERS.items())
    clamp = ""
    if cfg.mss_limit is not None:
        limit = cfg.mss_limit
        require(type(limit) is int and 28 <= limit <= 65495, "无效的 TCP MSS 上限")
        # Also match SYN-ACK. Neither a smaller MSS nor a missing option is rewritten.
        clamp = (f'\n        {same_tun} tcp flags & syn == syn tcp option maxseg size > {limit} '
                 f'counter tcp option maxseg size set {limit} comment "sslb:{MSS_COUNTER}"')
    body = f"""{phones}
    chain reflect_in {{
        type filter hook prerouting priority -350; policy accept;
        {ingress} ip saddr @phones ip daddr {target} counter ip daddr set ip saddr ip saddr set {target} notrack comment "sslb:matched"
        {ingress} ip daddr {target} counter drop comment "sslb:denied"
    }}
    chain reflect_forward {{
        type filter hook forward priority 10; policy accept;
        {ingress} {reflected} oifname != {dev} counter drop comment "sslb:wrong_route"
        {same_tun} counter comment "sslb:forwarded"{signals}{clamp}
    }}
    chain reflect_out {{
        type filter hook postrouting priority 300; policy accept;
        oif {cfg.ifindex} oifname {dev} {reflected} counter comment "sslb:returned"
    }}"""
    return _table("ip", body)


def _table(family: str, body: str) -> tuple[str, str]:
    owner = OWNER + hashlib.sha256(body.encode("ascii")).hexdigest()[:16]
    return owner, f'create table {family} {TABLE} {{\n    comment "{owner}"\n{body}\n}}\n'


@dataclass
class Snapshot:
    handle: int
    owner: str
    counters: dict
    complete: bool
    shape: str
    family: str = "ip"
    device: str | None = None

    def matches(self, cfg: Settings) -> bool:
        return (self.complete and self.family == ("netdev" if cfg.path == "direct" else "ip")
                and (self.family != "netdev" or self.device == cfg.iface)
                and self.owner == rules(cfg)[0]
                and (MSS_COUNTER in self.counters) == (cfg.mss_limit is not None))


def parse_table(data) -> Snapshot:
    """Reject a namesake or third-party additions instead of deleting their rules."""
    msg = f"同名表 {TABLE} 不属于本项目或混有其他对象，拒绝修改"
    objects = data["nftables"]
    table = next((x["table"] for x in objects if "table" in x), {})
    owner = table.get("comment", "")
    family = table.get("family")
    require(family in ("ip", "netdev") and table.get("name") == TABLE
            and re.fullmatch(re.escape(OWNER) + "[0-9a-f]{16}", owner),
            msg, "TABLE_CONFLICT")
    direct = family == "netdev"
    hooks = DIRECT_HOOKS if direct else HOOKS
    expected = DIRECT_COUNTERS if direct else COUNTERS
    forwarding_chain = "reflect_same" if direct else "reflect_forward"
    chains, counters, has_set = {}, {}, False
    devices = {}
    for entry in objects:
        if "metainfo" in entry or "table" in entry:
            continue
        if "chain" in entry:
            c = entry["chain"]
            require(c["name"] in hooks, msg, "TABLE_CONFLICT")
            chains[c["name"]] = (c.get("hook"), c.get("prio"))
            if direct and c["name"] in ("reflect_in", "reflect_out"):
                devices[c["name"]] = c.get("dev")
        elif "set" in entry:
            require(entry["set"]["name"] == "phones", msg, "TABLE_CONFLICT")
            has_set = bool(entry["set"].get("elem"))
        elif "rule" in entry:
            r = entry["rule"]
            name = r.get("comment", "").removeprefix("sslb:")
            require((name in expected or (not direct and name == MSS_COUNTER))
                    and name not in counters and r.get("comment") == "sslb:" + name
                    and (name not in (*TCP_FILTERS, MSS_COUNTER) or r["chain"] == forwarding_chain)
                    and r["chain"] in hooks, msg, "TABLE_CONFLICT")
            counter = next((e["counter"] for e in r["expr"] if "counter" in e), None)
            require(isinstance(counter, dict), msg, "TABLE_CONFLICT")
            counters[name] = {k: int(counter[k]) for k in ("packets", "bytes")}
        else:
            raise Fault("TABLE_CONFLICT", msg)
    core = tuple(k for k in counters if k != MSS_COUNTER)
    complete = chains == hooks and has_set and core == expected
    # Exclude changing values, retain handles so an in-place edit is detected too.
    shape = re.sub(r'"(packets|bytes)": *[0-9]+', r'"\1":0', json.dumps(objects, sort_keys=True))
    device = devices.get("reflect_in")
    if direct:
        complete = complete and bool(device) and device == devices.get("reflect_out")
    return Snapshot(int(table["handle"]), owner, counters, complete, shape, family, device)


def snapshot() -> Snapshot | None:
    try:
        # A switch and stale-table recovery must account for both families. Listing
        # names first also works on kernels without netdev support.
        index = read_json("nft", "-j", "list", "tables", code="NFT_READ_FAILED")
        families = [row["table"]["family"] for row in index["nftables"]
                    if row.get("table", {}).get("name") == TABLE
                    and row["table"]["family"] in ("ip", "netdev")]
        require(len(families) <= 1, "ip 和 netdev 同时存在同名表，拒绝替换", "TABLE_CONFLICT")
        if not families:
            return None
        data = read_json("nft", "-aj", "list", "table", families[0], TABLE,
                         code="NFT_READ_FAILED", absent=True)
        return parse_table(data) if data is not None else None
    except (KeyError, ValueError, TypeError, AttributeError):
        raise Fault("NFT_READ_FAILED", "nft 表结构或计数器格式无法识别，拒绝修改") from None


def checked_batch(cfg: Settings, old: Snapshot | None) -> tuple[str, str]:
    owner, batch = rules(cfg)
    # The numeric handle ties the delete to the table that was checked. The
    # exclusive create and delete belong to one kernel transaction.
    if old:
        batch = f"delete table {old.family} handle {old.handle}\n" + batch
    try:
        execute("nft", "-c", "-f", "-", stdin=batch, code="NFT_CHECK_FAILED")
    except Fault as exc:
        if cfg.path != "direct":
            raise
        raise Fault("DIRECT_UNAVAILABLE", "请核对 netdev ingress/egress、nft_fwd_netdev 和 TUN 状态，"
                    f"未自动改用其他路径。{exc.detail}") from None
    return owner, batch


def install(cfg: Settings, old: Snapshot | None) -> Snapshot:
    _, batch = checked_batch(cfg, old)
    execute("nft", "-f", "-", stdin=batch, code="NFT_LOAD_FAILED")
    result = snapshot()
    require(result and result.matches(cfg),
            "规则回读与预期不一致，检查内核 nftables 支持", "NFT_VERIFY_FAILED")
    return result


def cleanup(handle: int | None = None):
    table = snapshot()
    if table is not None:
        require(handle is None or table.handle == handle, "表已被替换，拒绝删除", "TABLE_CONFLICT")
        execute("nft", "delete", "table", table.family, "handle", str(table.handle), code="CLEANUP_FAILED")
