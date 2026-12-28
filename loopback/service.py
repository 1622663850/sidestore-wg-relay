"""One supervisor per network namespace. Read-only health checks never reconfigure it."""
from __future__ import annotations

import json
import signal
import socket
import threading
import time

from . import firewall, network, rules
from .config import Fault, Settings, require

POLL = 5


def emit(code: str, detail: str):
    print(f"{code} {detail}", flush=True)


def lock():
    # Linux abstract sockets are scoped to a network namespace, including when
    # two sidecars have separate filesystems. No listening socket or port.
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.bind(b"\0ss-et-loopback.v1")
    except OSError:
        sock.close()
        raise Fault("ALREADY_RUNNING", "此网络命名空间已有实例或无法取得锁") from None
    return sock


class Monitor:
    def __init__(self):
        self.last = None
        self.idle_since = time.monotonic()
        self.last_warn = None
        self.gap = 0
        self.window = {}
        self.since = None

    def tcp_summary(self, counts, now):
        # Aggregate all authorized clients. Do not log addresses, ports or payloads.
        keys = ("matched", "forwarded", "returned", *rules.TCP_FILTERS, rules.MSS_COUNTER)
        current = {k: counts.get(k, 0) for k in keys}
        delta = {k: v - self.window.get(k, 0) for k, v in current.items()}
        if min(delta.values()) < 0:
            self.window, self.since = current, None
            return
        if not delta["matched"]:
            return
        if self.since is None:
            self.since = now
        if self.last != current["matched"] and now - self.since < 30:
            return
        emit("TCP_WINDOW", " ".join(f"{k.removeprefix('tcp_')}={v}" for k, v in delta.items()))
        self.window, self.since = current, None

    def sample(self, snap: rules.Snapshot, now: float):
        counts = {k: v["packets"] for k, v in snap.counters.items()}
        self.tcp_summary(counts, now)
        if self.last is None or self.last != counts["matched"]:
            self.idle_since = now
            self.last_warn = None
        elif now - self.idle_since >= 60 and (self.last_warn is None or now - self.last_warn >= 900):
            emit("NO_HITS", "最近无新增授权命中。手机空闲属正常，否则核对对端、路由和源地址")
            self.last_warn = now
        self.last = counts["matched"]
        gap = counts["matched"] - counts["returned"]
        if gap > self.gap:
            hint = ("检查 TUN 状态、直接回送规则和 netdev egress"
                    if snap.family == "netdev" else "检查 TUN MTU、回程、rp_filter、转发和防火墙")
            emit("RETURN_GAP", f"命中与回送出现差额，{hint} "
                 f"matched={self.last} forwarded={counts['forwarded']} returned={counts['returned']} "
                 f"wrong_route={counts['wrong_route']}")
        self.gap = gap


def status(cfg: Settings, source=None, quiet=False) -> int:
    report = {"interface": cfg.iface, "target": str(cfg.target), "mode": "external", "path": cfg.path}
    errors = []
    try:
        cfg = network.bind_interface(cfg, report)
        network.inspect_network(cfg, report, source)
        firewall.inspect(cfg, report)
    except Fault as exc:
        errors.append(str(exc))
    try:
        snap = rules.snapshot()
        require(snap is not None, "规则表不存在", "NFT_MISSING")
        report["counters"] = snap.counters
        report["table_handle"] = snap.handle
        report["table_family"] = snap.family
        require(snap.complete and (not cfg.ifindex or snap.matches(cfg)),
                "规则缺失或与当前 TUN、配置不符", "NFT_DRIFT")
        matched = snap.counters["matched"]["packets"]
        returned = snap.counters["returned"]["packets"]
        checkpoint = "TUN_EGRESS" if snap.family == "netdev" else "POSTROUTED"
        report["traffic"] = ("RETURN_GAP" if matched > returned else checkpoint if matched
                             else "DENIED_ONLY" if snap.counters["denied"]["packets"] else "NO_HITS")
    except Fault as exc:
        errors.append(str(exc))
    report.update(ready=not errors, errors=errors)
    if not quiet or errors:
        print(json.dumps(report, ensure_ascii=False, indent=None if quiet else 2))
    return int(bool(errors))


def cleanup(handle: int | None = None, *, manage_firewall=True):
    """Withdraw matching exceptions first, even if the table was removed externally."""
    try:
        if manage_firewall:
            firewall.reconcile(None)
    finally:
        rules.cleanup(handle)


def serve(cfg: Settings, done: threading.Event):
    owned, last_state = None, None
    monitor = Monitor()
    try:
        while not done.is_set():
            facts = {}
            try:
                bound = network.bind_interface(cfg, facts)
                network.inspect_network(bound, facts)
                current = rules.snapshot()
                if (not owned or not current or current.shape != owned.shape or not current.matches(bound)):
                    current = owned = rules.install(bound, current)
                    monitor = Monitor()
                    emit("NFT_LOADED", "已在单次事务中加载独立规则")
                grants = firewall.reconcile(bound)
                state = ("READY", bound.ifindex, facts["tun_mtu"], grants)
                if state != last_state:
                    emit("READY", f"interface={bound.iface} ifindex={bound.ifindex} target={bound.target} path={bound.path} "
                         f"mtu={facts['tun_mtu']} mss={bound.mss_limit or 'off'} rp_filter={facts['rp_filter']} "
                         f"send_redirects={facts['send_redirects']} firewall_rules={grants}")
                    last_state = state
                monitor.sample(current, time.monotonic())
            except Fault as exc:
                if cfg.firewall == "auto" and exc.code in (
                        "FIREWALL_WAIT", "FIREWALL_CONFLICT", "TABLE_CONFLICT"):
                    firewall.reconcile(None)
                # A disappearing or repurposed TUN must not leave an active reflection policy.
                if (owned or last_state is None) and exc.code in (
                        "IFACE_WAIT", "NOT_TUN", "IFACE_ADDRESS", "PHONE_DENIED", "ROUTE_CONFLICT",
                        "RETURN_ROUTE_FAILED", "FORWARDING_OFF", "CONFIG_INVALID"):
                    cleanup(owned.handle if owned else None, manage_firewall=cfg.firewall == "auto")
                    owned = None
                if last_state != exc.code:
                    emit(exc.code, exc.detail)
                    last_state = exc.code
            done.wait(1 if last_state == "IFACE_WAIT" else POLL)
    finally:
        if owned:
            cleanup(owned.handle, manage_firewall=cfg.firewall == "auto")
            emit("CLEANUP_OK", "已撤回本项目的放行和独立规则")


def stop_event():
    done = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: done.set())
    return done
