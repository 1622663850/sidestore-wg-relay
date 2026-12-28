"""Single-device SideStore relay. All network operations are container-local."""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
import time
from ipaddress import IPv4Address, IPv4Interface
from pathlib import Path

from loopback import rules
from loopback.config import Fault, Settings, require
from loopback.service import lock, stop_event
from loopback.system import execute, read_json

DEV = "wg-ss"
NODE = "10.233.91.1/24"
PHONE = "10.233.91.2/32"
TARGET = "10.7.0.1"
PORT = 51820
MTU = 1280
STATE = Path("/state/wg")
GUARD = "ss_wg_limit"


def wg(*args, data=None):
    return execute("wg", *args, stdin=data, code="WG_FAILED").strip()


def endpoint(host: str, port: str) -> str:
    require(re.fullmatch(r"[1-9][0-9]{0,4}", port) and int(port) <= 65535,
            "WG_PORT 必须是 1 到 65535 之间的十进制端口")
    if re.fullmatch(r"[0-9.]+", host):
        try:
            ip = IPv4Address(host)
        except ValueError:
            raise Fault("CONFIG_INVALID", "请填写有效的中转机 IPv4 地址") from None
        require(not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or
                     ip.is_link_local or ip.is_reserved or str(ip) in (TARGET, PHONE[:-3], NODE[:-3])),
                "请使用手机能直接访问的中转机地址")
    else:
        require(len(host) <= 253 and "." in host and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
            for part in host.split(".")), "只填域名或 IPv4，不要含协议、路径、端口或空格")
    return f"{host}:{port}"


def write_new(path: Path, content: str):
    """Publish only complete private files. Never overwrite an existing entry."""
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=path.parent,
                                     delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            os.link(tmp, path)
        finally:
            tmp.unlink()


def private_read(path: Path) -> str:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and info.st_mode & 0o077 == 0 and info.st_size <= 4096,
            "检查密钥目录内文件属主、类型及 0600 权限", "UNSAFE_FILE")
    return path.read_text(encoding="ascii")


def keys(create=False):
    path = STATE / "keys.json"
    if create and not os.path.lexists(STATE):
        STATE.mkdir(mode=0o700)
        write_new(path, json.dumps({"server": wg("genkey"), "phone": wg("genkey")}) + "\n")
    info = STATE.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
            info.st_mode & 0o077 == 0, "私有目录需为本用户所有且权限 0700", "UNSAFE_DIR")
    require(path.is_file(), "缺少原密钥，请恢复备份，未生成替代密钥", "MISSING_KEYS")
    pair = json.loads(private_read(path))
    require(isinstance(pair, dict) and all(isinstance(pair.get(k), str) and
            re.fullmatch(r"[A-Za-z0-9+/]{43}=", pair[k]) for k in ("server", "phone"))
            and pair["server"] != pair["phone"], "密钥文件无效，请恢复原备份", "INVALID_KEYS")
    return pair


def public(key):
    return wg("pubkey", data=key + "\n")


def export(host):
    address = endpoint(host, os.environ.get("WG_PORT", str(PORT)))
    pair = keys()
    text = (
        f"[Interface]\nPrivateKey = {pair['phone']}\nAddress = {PHONE}\nMTU = {MTU}\n\n"
        f"[Peer]\nPublicKey = {public(pair['server'])}\nEndpoint = {address}\n"
        f"AllowedIPs = {TARGET}/32\nPersistentKeepalive = 25\n"
    )
    path = STATE / "phone.conf"
    if os.path.lexists(path):
        require(private_read(path) == text, "旧 phone.conf 与新配置不同，请先安全移走旧文件",
                "FILE_EXISTS")
    else:
        write_new(path, text)
    print("手机配置已就绪，位于 ./secrets/wg/phone.conf。请私下传输，不要粘贴到聊天或日志。")


def ip(*args):
    execute("ip", *args, code="WG_INTERFACE")


def binding():
    rows = read_json("ip", "-d", "-j", "link", "show", "dev", DEV, code="WG_INTERFACE")
    row = rows[0]
    require(row["linkinfo"]["info_kind"] == "wireguard" and row["mtu"] == MTU
            and "UP" in row["flags"], "未找到可用的专用 WireGuard 接口", "WG_INTERFACE")
    cfg = Settings.load({"SS_INTERFACE": DEV, "SS_ALLOW": PHONE, "SS_PATH": "direct",
                         "SS_TARGET": TARGET, "SS_FIREWALL": "off"})
    return cfg.bind(IPv4Interface(NODE), int(row["ifindex"]), mtu=MTU)


def check_guard():
    state = read_json("nft", "-j", "list", "chain", "netdev", GUARD, "inbound",
                      code="GUARD_MISSING")["nftables"]
    chain = next((x["chain"] for x in state if "chain" in x), {})
    require(chain.get("dev") == DEV and chain.get("policy") == "drop" and
            chain.get("hook") == "ingress" and chain.get("prio") == 310 and
            not any("rule" in x for x in state), "回环专用入口保护异常", "GUARD_INVALID")


def verify():
    cfg = binding()
    pair = keys()
    peer = public(pair["phone"])
    require(wg("show", DEV, "listen-port") == str(PORT) and
            wg("show", DEV, "public-key") == public(pair["server"]) and
            wg("show", DEV, "allowed-ips").split() == [peer, PHONE],
            "WireGuard 对端、端口或地址异常", "WG_DRIFT")
    check_guard()
    snap = rules.snapshot()
    require(snap and snap.matches(cfg), "回环规则不完整", "NFT_DRIFT")
    return snap


def status():
    snap = verify()
    hs = int(wg("show", DEV, "latest-handshakes").split()[1])
    _, rx, tx = wg("show", DEV, "transfer").split()
    print(json.dumps({"ready": True, "interface": DEV, "target": TARGET, "phone": PHONE,
                      "last_handshake_seconds_ago": max(0, int(time.time()) - hs) if hs else None,
                      "wg_rx_bytes": int(rx), "wg_tx_bytes": int(tx),
                      "table_handle": snap.handle, "counters": snap.counters}, indent=2))


def serve():
    done = stop_event()
    pair = keys(create=True)
    conf = (f"[Interface]\nPrivateKey = {pair['server']}\nListenPort = {PORT}\n"
            f"[Peer]\nPublicKey = {public(pair['phone'])}\nAllowedIPs = {PHONE}\n")
    require(rules.snapshot() is None, "网络空间已有回环表，拒绝接管", "TABLE_CONFLICT")
    ip("link", "add", DEV, "type", "wireguard")
    snap = None
    guarded = False
    try:
        ip("addr", "add", NODE, "dev", DEV)
        # Reflected packets leave at priority 300. Nothing else may enter the stack,
        # including traffic to the container, the Docker network or the Internet.
        guard = (f'create table netdev {GUARD} {{\n chain inbound {{\n'
                 f' type filter hook ingress device "{DEV}" priority 310; policy drop;\n }}\n}}\n')
        execute("nft", "-f", "-", stdin=guard, code="GUARD_FAILED")
        guarded = True
        ip("link", "set", "dev", DEV, "mtu", str(MTU), "up")
        snap = rules.install(binding(), None)
        # Install the only authenticated peer after both filters are active.
        wg("setconf", DEV, "/proc/self/fd/0", data=conf)
        verify()
        print(f"READY interface={DEV} target={TARGET} mtu={MTU} path=direct")
        while not done.wait(15):
            current = verify()
            require(current.handle == snap.handle and current.shape == snap.shape,
                    "回环规则已被外部修改", "NFT_DRIFT")
    finally:
        ip("link", "set", "dev", DEV, "down")
        if snap:
            rules.cleanup(snap.handle)
        if guarded:
            check_guard()
            execute("nft", "delete", "table", "netdev", GUARD, code="GUARD_CLEANUP")
        ip("link", "del", DEV)
        print("CLEANUP_OK")


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description="SideStore 单容器 WireGuard 回环")
    sub = cli.add_subparsers(dest="action", required=True)
    for name in ("run", "health", "status"):
        sub.add_parser(name)
    sub.add_parser("client").add_argument("host")
    args = cli.parse_args()
    if args.action == "run":
        with lock():
            serve()
    elif args.action == "client":
        export(args.host)
    elif args.action == "status":
        status()
    else:
        verify()


if __name__ == "__main__":
    try:
        main()
    except Fault as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        # The original exception may contain client configuration or tool output.
        print("RELAY_ERROR", type(exc).__name__, file=sys.stderr)
        sys.exit(2)
