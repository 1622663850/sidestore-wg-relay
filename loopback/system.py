"""Bounded, shell-free calls. Do not pass through untrusted tool output."""
import json
import os
import subprocess
from pathlib import Path

from .config import Fault


def execute(*args: str, code: str, stdin: str | None = None, absent=False) -> str | None:
    try:
        p = subprocess.run(args, input=stdin, text=True, encoding="utf-8", errors="replace",
                           capture_output=True, timeout=6, env={"PATH": os.environ["PATH"], "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise Fault(code, f"{args[0]} 执行超时") from None
    except OSError:
        raise Fault(code, f"{args[0]} 无法执行，请检查程序和权限") from None
    if p.returncode:
        if absent and "No such file or directory" in p.stderr:
            return None
        hint = next((x for x in ("Operation not permitted", "Permission denied",
                                 "Operation not supported", "Invalid argument", "File exists",
                                 "No such file or directory", "Network is unreachable",
                                 "Invalid cross-device link", "syntax error") if x in p.stderr), "")
        raise Fault(code, f"{args[0]} 退出码 {p.returncode} {hint}".rstrip())
    return p.stdout


def read_json(*args: str, code: str, absent=False):
    raw = execute(*args, code=code, absent=absent)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        raise Fault(code, f"{args[0]} 未返回有效 JSON") from None


def sysctl(key: str) -> int:
    try:
        return int((Path("/proc/sys/net/ipv4") / key).read_text(encoding="ascii"))
    except (OSError, ValueError):
        raise Fault("SYSCTL_UNREADABLE", f"无法读取 net/ipv4/{key}") from None
