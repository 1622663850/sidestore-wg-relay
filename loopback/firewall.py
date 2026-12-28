"""Manage only tagged iptables-nft exceptions in Docker's existing user chain."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

from . import network
from .config import Settings, require
from .system import execute, read_json

CHAIN = "DOCKER-USER"
TAG = "sslb-fw-v1-"


def _entry(dev, target, subnet):
    match = (f"-s {target}/32 -d {subnet} -i {dev} -o {dev} "
             "-m conntrack --ctstate UNTRACKED")
    fingerprint = hashlib.sha256(match.encode("ascii")).hexdigest()[:16]
    return f"{match} -m comment --comment {TAG}{fingerprint} -j ACCEPT"


def _owned(body):
    if TAG not in body:
        return False
    fields = re.match(r"-s ([0-9.]+)/32 -d ([0-9./]+) -i ([A-Za-z0-9_.-]{1,15}) ", body)
    return bool(fields and body == _entry(fields[3], fields[1], fields[2]))


@dataclass
class Plan:
    policy: str
    actual: list[str]
    wanted: list[str]
    before_return: int | None = None
    in_order: bool = True

    @property
    def current(self):
        return self.actual == self.wanted and self.in_order

    def apply(self, *, check=False):
        if self.current:
            return
        # One nft-backed xtables transaction. Never declare, replace or flush shared chains.
        lines = ["*filter"]
        lines.extend(f"-D {CHAIN} {body}" for body in self.actual)
        if self.before_return is not None:
            lines.extend(f"-I {CHAIN} {self.before_return} {body}" for body in reversed(self.wanted))
        else:
            lines.extend(f"-A {CHAIN} {body}" for body in self.wanted)
        lines.append("COMMIT")
        cmd = ["iptables-nft-restore", "--wait", "2", "--noflush"]
        if check:
            cmd.append("--test")
        execute(*cmd, stdin="\n".join(lines) + "\n",
                code="FIREWALL_CHECK_FAILED" if check else "FIREWALL_APPLY_FAILED")


def plan(cfg: Settings | None) -> Plan:
    """None requests cleanup. Inspect with nft first so probes never create a filter table."""
    if cfg and cfg.firewall == "off":
        return Plan(network.forward_policy(), [], [])
    policy = network.forward_policy(strict=True) if cfg else "unknown"
    # Direct reflection never enters FORWARD. Only retire our own stale grants on migration.
    active = bool(cfg and cfg.path == "forward" and policy == "drop")
    chain = read_json("nft", "-j", "list", "chain", "ip", "filter", CHAIN,
                      code="FIREWALL_READ_FAILED", absent=True)
    require(chain or not active, "等待 Docker 创建 DOCKER-USER 链", "FIREWALL_WAIT")
    if not chain:
        return Plan(policy, [], [])
    current = execute("iptables-nft", "-S", CHAIN, code="FIREWALL_READ_FAILED")
    prefix = f"-A {CHAIN} "
    bodies = [line[len(prefix):] for line in current.splitlines() if line.startswith(prefix)]
    actual, foreign = [], []
    for body in bodies:
        (actual if _owned(body) else foreign).append(body)
    if not active:
        return Plan(policy, actual, [])
    forward = execute("iptables-nft", "-S", "FORWARD", code="FIREWALL_READ_FAILED").splitlines()
    jump = f"-A FORWARD -j {CHAIN}"
    require(jump in forward,
            "等待 FORWARD 跳转到 DOCKER-USER，未改动其他链", "FIREWALL_WAIT")
    require(not any(re.match(r"-A FORWARD -j (RETURN|DROP|REJECT)\b", line)
                    for line in forward[:forward.index(jump)]),
            "FORWARD 在用户链之前已有无条件拒绝或返回，保留管理员规则", "FIREWALL_CONFLICT")
    # Older Docker releases add a final RETURN. Keep all administrator rules ahead of us.
    tail = foreign[-1:] if foreign[-1:] == ["-j RETURN"] else []
    pos = len(foreign) - len(tail)
    require(not any(re.match(r"-j (RETURN|DROP|REJECT)\b", line) for line in foreign[:pos]),
            "DOCKER-USER 中已有无条件拒绝或提前返回，保留管理员规则", "FIREWALL_CONFLICT")
    wanted = [_entry(cfg.iface, cfg.target, subnet) for subnet in cfg.sources]
    return Plan(policy, actual, wanted, pos + 1 if tail else None,
                bodies == foreign[:pos] + actual + tail)


def inspect(cfg: Settings, report: dict, *, check=False):
    pending = plan(cfg)
    current = pending.current
    report["ip_filter_forward_policy"] = pending.policy
    report["firewall"] = {
        "chain": CHAIN,
        "mode": cfg.firewall,
        "state": ("pending" if not current else "not_used" if cfg.path == "direct" else
                  "disabled" if cfg.firewall == "off" else
                  "active" if pending.wanted else "not_required"),
        "managed_rules": len(pending.actual),
        "expected_rules": len(pending.wanted),
    }
    if check:
        pending.apply(check=True)
    else:
        require(current, "防火墙例外尚未就绪或已被改动", "FIREWALL_DRIFT")


def reconcile(cfg: Settings | None):
    pending = plan(cfg)
    if not pending.current:
        pending.apply()
        now = plan(cfg)
        require(now.current, "防火墙规则回读不一致", "FIREWALL_DRIFT")
    return len(pending.wanted)
