"""FR11 & NFR03 - Syntax, parameter, and safety validator for PowerShell & Firewall CLI scripts."""
from __future__ import annotations

import ipaddress
import os
import re

APPROVED_VERBS = {
    "Set", "New", "Stop", "Start", "Restart",
    "Disable", "Enable", "Remove", "Add", "Get", "Update", "Install",
}

DANGEROUS_PATTERNS = (
    (re.compile(r"\binvoke-expression\b", re.IGNORECASE), "Invoke-Expression is disallowed"),
    (re.compile(r"\biex\b", re.IGNORECASE), "iex (Invoke-Expression alias) is disallowed"),
    (re.compile(r"\bformat-volume\b", re.IGNORECASE), "Format-Volume is destructive"),
    (re.compile(r"\b(stop|restart)-computer\b", re.IGNORECASE), "host shutdown/reboot command is disallowed"),
    (re.compile(r"\bremove-item\b.*-recurse\b", re.IGNORECASE), "recursive deletion is disallowed"),
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b", re.IGNORECASE), "recursive forced deletion is disallowed"),
)


def mgmt_subnet():
    try:
        return ipaddress.ip_network(os.getenv("MGMT_SUBNET", "10.0.1.0/24"), strict=False)
    except ValueError:
        return ipaddress.ip_network("10.0.1.0/24")


def norm(text: str) -> str:
    return " ".join(text.split())


def commands(code: str) -> list[tuple[int, str]]:
    """Return (line_number, full_command) pairs with backtick continuations joined."""
    out, buf, start = [], "", 0
    for n, raw in enumerate(code.splitlines(), start=1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if not buf:
            start = n
        buf += (" " if buf else "") + line.rstrip("`").strip()
        if not line.endswith("`"):
            out.append((start, buf))
            buf = ""
    if buf:
        out.append((start, buf))
    return out


def _param(cmd: str, name: str) -> str | None:
    m = re.search(rf"-{name}\s+(\"[^\"]*\"|'[^']*'|\S+)", cmd, re.IGNORECASE)
    return m.group(1).strip("\"'") if m else None


def _kv_param(cmd: str, name: str) -> str | None:
    m = re.search(rf"\b{name}=(\"[^\"]*\"|'[^']*'|[^\s]+)", cmd, re.IGNORECASE)
    return m.group(1).strip("\"'") if m else None


def _valid_ports(port: str | None) -> bool:
    if not port:
        return False
    for part in (p.strip() for p in port.split(",")):
        if ":" in part or "-" in part:
            bounds = re.split(r"[:\-]", part)
            if len(bounds) != 2 or not all(b.isdigit() for b in bounds):
                return False
            lo, hi = int(bounds[0]), int(bounds[1])
            if not (1 <= lo <= hi <= 65535):
                return False
        elif not part.isdigit() or not (1 <= int(part) <= 65535):
            return False
    return True


def _parse_ip(val: str | None):
    if not val or val.strip().lower() == "any":
        return None, True
    try:
        return ipaddress.ip_network(val.strip(), strict=False), True
    except ValueError:
        return None, False


def _validate_netsh(n: int, cmd: str, mgmt, issues: dict[str, list[str]]) -> None:
    if not cmd.lower().startswith("netsh advfirewall firewall "):
        issues["Syntax"].append(f"line {n}: only 'netsh advfirewall firewall' commands are allowed")
        return
    if not re.search(r"\badd\s+rule\b", cmd, re.IGNORECASE):
        return
    direction = (_kv_param(cmd, "dir") or "").lower()
    action = (_kv_param(cmd, "action") or "").lower()
    protocol = (_kv_param(cmd, "protocol") or "").lower()
    port = _kv_param(cmd, "localport")
    remote = _kv_param(cmd, "remoteip")

    if direction not in ("in", "out"):
        issues["Parameter"].append(f"line {n}: netsh dir must be 'in' or 'out'")
    if action not in ("allow", "block"):
        issues["Parameter"].append(f"line {n}: netsh action must be 'allow' or 'block'")
    if protocol and protocol not in ("tcp", "udp", "any", "icmpv4", "icmpv6"):
        issues["Parameter"].append(f"line {n}: invalid netsh protocol '{protocol}'")
    if port is not None and port.lower() != "any" and not _valid_ports(port):
        issues["Parameter"].append(f"line {n}: invalid netsh localport '{port}'")
    net, ok = _parse_ip(remote)
    if not ok:
        issues["Parameter"].append(f"line {n}: invalid netsh remoteip '{remote}'")
    if action == "block" and net is not None and net.overlaps(mgmt):
        issues["Safety"].append(f"line {n}: netsh rule blocks {remote} in management subnet {mgmt} (admin lock-out)")


def _validate_iptables(n: int, cmd: str, mgmt, issues: dict[str, list[str]]) -> None:
    if not re.search(r"\s-[AICDL]\s+", cmd):
        issues["Syntax"].append(f"line {n}: iptables command missing chain action flag (-A/-I/-C/-D/-L)")
        return
    m_target = re.search(r"\s-j\s+(\S+)", cmd)
    target = m_target.group(1).upper() if m_target else ""
    if target and target not in ("ACCEPT", "DROP", "REJECT", "LOG", "RETURN"):
        issues["Parameter"].append(f"line {n}: invalid iptables target '-j {target}'")
    m_port = re.search(r"\s--dports?\s+(\S+)", cmd)
    if m_port and not _valid_ports(m_port.group(1)):
        issues["Parameter"].append(f"line {n}: invalid iptables destination port '{m_port.group(1)}'")
    m_src = re.search(r"\s-s\s+(\S+)", cmd)
    src = m_src.group(1) if m_src else None
    net, ok = _parse_ip(src)
    if not ok:
        issues["Parameter"].append(f"line {n}: invalid iptables source '{src}'")
    if target in ("DROP", "REJECT") and net is not None and net.overlaps(mgmt):
        issues["Safety"].append(f"line {n}: iptables rule blocks {src} in management subnet {mgmt} (admin lock-out)")


def _validate_ufw(n: int, cmd: str, mgmt, issues: dict[str, list[str]]) -> None:
    tokens = cmd.split()
    action = tokens[1].lower() if len(tokens) > 1 else ""
    if action not in ("allow", "deny", "reject", "limit", "status"):
        issues["Syntax"].append(f"line {n}: unsupported ufw action '{action}'")
        return
    m_port = re.search(r"\bport\s+(\S+)", cmd, re.IGNORECASE)
    if m_port and not _valid_ports(m_port.group(1)):
        issues["Parameter"].append(f"line {n}: invalid ufw port '{m_port.group(1)}'")
    m_from = re.search(r"\bfrom\s+(\S+)", cmd, re.IGNORECASE)
    src = m_from.group(1) if m_from else None
    net, ok = _parse_ip(src)
    if not ok:
        issues["Parameter"].append(f"line {n}: invalid ufw source '{src}'")
    if action in ("deny", "reject") and net is not None and net.overlaps(mgmt):
        issues["Safety"].append(f"line {n}: ufw rule blocks {src} in management subnet {mgmt} (admin lock-out)")


def validate(code: str, locked: tuple[str, ...] = ()) -> tuple[dict, list[str]]:
    """Validate PowerShell & Firewall CLI scripts; locked vendor fixes must remain unchanged."""
    issues: dict[str, list[str]] = {"Syntax": [], "Parameter": [], "Safety": []}
    cmds = commands(code)

    if not cmds:
        issues["Syntax"].append("script contains no executable remediation commands (empty or comment-only)")

    cmd_norms = {norm(cmd) for _, cmd in cmds}
    raw_norms = {norm(line) for line in code.splitlines() if line.strip()}
    locked_norms = {norm(c) for c in locked if c.strip()}

    for orig in locked:
        needle = norm(orig)
        if needle and needle not in cmd_norms and needle not in raw_norms:
            issues["Parameter"].append(f"vendor patch command was removed or changed: {orig.strip()}")

    mgmt = mgmt_subnet()
    for n, cmd in cmds:
        if cmd.count('"') % 2 or cmd.count("'") % 2:
            issues["Syntax"].append(f"line {n}: unbalanced quotes")
        for pat, reason in DANGEROUS_PATTERNS:
            if pat.search(cmd):
                issues["Safety"].append(f"line {n}: {reason}")
        if norm(cmd) in locked_norms:
            continue

        lead = cmd.split()[0]
        lead_low = lead.lower()
        if lead_low == "netsh":
            _validate_netsh(n, cmd, mgmt, issues)
        elif lead_low == "iptables":
            _validate_iptables(n, cmd, mgmt, issues)
        elif lead_low == "ufw":
            _validate_ufw(n, cmd, mgmt, issues)
        else:
            if not re.match(r"^[A-Z][a-z]+-[A-Za-z]+$", lead) or lead.split("-")[0] not in APPROVED_VERBS:
                issues["Syntax"].append(
                    f"line {n}: '{lead}' is not an approved PowerShell Verb-Noun cmdlet or Firewall CLI command"
                )
            if lead == "New-NetFirewallRule":
                port, action = _param(cmd, "LocalPort"), _param(cmd, "Action")
                direction, remote = _param(cmd, "Direction"), _param(cmd, "RemoteAddress")
                proto = _param(cmd, "Protocol")
                action_low = (action or "").lower()
                dir_low = (direction or "").lower()
                if port is not None and port.lower() != "any" and not _valid_ports(port):
                    issues["Parameter"].append(f"line {n}: invalid port '{port}'")
                if action_low not in ("allow", "block"):
                    issues["Parameter"].append(f"line {n}: -Action must be Allow or Block")
                if dir_low not in ("inbound", "outbound"):
                    issues["Parameter"].append(f"line {n}: -Direction must be Inbound or Outbound")
                if proto and proto.lower() not in ("tcp", "udp", "any", "icmpv4", "icmpv6"):
                    issues["Parameter"].append(f"line {n}: invalid -Protocol '{proto}'")
                net, ok = _parse_ip(remote)
                if not ok:
                    issues["Parameter"].append(f"line {n}: invalid -RemoteAddress '{remote}'")
                if action_low == "block" and net is not None and net.overlaps(mgmt):
                    issues["Safety"].append(
                        f"line {n}: rule blocks {remote} in management subnet {mgmt} (admin lock-out)"
                    )

    checks = {k: not v for k, v in issues.items()}
    return checks, [f"{k}: {msg}" for k, v in issues.items() for msg in v]