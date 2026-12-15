from __future__ import annotations

import ipaddress
import re

from backend.reference import lookup_cve

# Table 4.1 - host role tiers (highest matching tier wins)
ROLE_TIERS = [
    (70, "Core Infrastructure", {"dc", "controller", "db", "database", "fin", "finance", "cust", "customer"}),
    (55, "Management", {"admin", "jump"}),
    (35, "Internal Service", {"app", "file", "mail"}),
    (15, "Endpoint / Perimeter", {"web", "pc", "laptop", "print"}),
]
DEFAULT_ROLE = (15, "Endpoint / Perimeter")

# Table 4.2 - network zones
ZONES = [
    (ipaddress.ip_network("10.0.1.0/24"), "Secure_Server_Zone", 30),
    (ipaddress.ip_network("10.0.0.0/24"), "Internal_Network", 20),
    (ipaddress.ip_network("192.168.1.0/24"), "DMZ", 10),
]
UNKNOWN_ZONE = ("Unknown", 10)

CRITICALITY_LEVELS = {"high": 85, "medium": 55, "low": 20}   # midpoints of Table 4.3 ranges
KEV_BONUS = 10              # added to Vuln when any CVE on the path is in CISA KEV
PRIVILEGE_BONUS = 20        # Administrator / Domain_Admin at the end of the path
HIGH_PRIVILEGES = {"administrator", "domain_admin"}
WEIGHTS = {"vuln": 0.40, "asset": 0.35, "chain": 0.25}


# ------------------------------------------------------------------ asset value
def role_score(hostname: str) -> tuple[int, str]:
    tokens = {re.sub(r"\d+$", "", t) for t in re.split(r"[-_.\s]+", hostname.lower()) if t}
    for score, tier, keywords in ROLE_TIERS:
        if tokens & keywords:
            return score, tier
    return DEFAULT_ROLE


def zone_score(ip: str | None) -> tuple[str, int]:
    try:
        addr = ipaddress.ip_address(ip)
    except (TypeError, ValueError):
        return UNKNOWN_ZONE
    for net, name, score in ZONES:
        if addr in net:
            return name, score
    return UNKNOWN_ZONE


def _criticality(path: dict) -> float | None:
    """Criticality supplied by the Attack Path Discovery Engine (score 1-100 or High/Medium/Low)."""
    value = path.get("target_criticality", path.get("criticality"))
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and 1 <= value <= 100:
        return float(value)
    if isinstance(value, str):
        return CRITICALITY_LEVELS.get(value.strip().lower())
    return None


def asset_value(path: dict, target: str, host_ips: dict[str, str]) -> dict:
    role, tier = role_score(target)
    zone, zscore = zone_score(host_ips.get(target))
    crit = _criticality(path)
    if crit is not None:
        return {"value": crit, "source": "Engine criticality", "role": role, "tier": tier, "zone": zone}
    return {"value": float(role + zscore), "source": "Role + Zone", "role": role, "tier": tier,
            "zone": zone, "zone_score": zscore}


# ------------------------------------------------------------------ components
def vuln_component(cves: list[dict]) -> float:
    scores = [c["cvss"] for c in cves]
    kev = KEV_BONUS if any(c.get("kev") for c in cves) else 0
    return min(100.0, 10 * (0.6 * max(scores) + 0.4 * sum(scores) / len(scores)) + kev)


def chain_component(hops: int, privilege: str | None) -> float:
    hops = max(hops, 1)
    bonus = PRIVILEGE_BONUS if (privilege or "").strip().lower() in HIGH_PRIVILEGES else 0
    return min(100.0, 80 / hops + bonus)


def risk_level(score: float) -> str:
    rounded = round(score)
    if rounded >= 70:
        return "High"
    if rounded >= 40:
        return "Medium"
    return "Low"


# ------------------------------------------------------------------ main
def _host_ips(paths: list[dict], reference: dict[str, str]) -> dict[str, str]:
    """Reference IPs, plus IPs the engine reveals: step N's source_ip is step N-1's target host."""
    ips = dict(reference)
    for p in paths:
        steps = sorted(p["path_sequence"], key=lambda s: s["step"])
        for prev, cur in zip(steps, steps[1:]):
            ips.setdefault(prev["target_host"], cur["source_ip"])
    return ips


def rank_paths(paths: list[dict], host_ref: dict[str, str], vuln_ref: dict[str, dict]) -> list[dict]:
    """Score every path, then sort and assign priority + level (Figure 4.11)."""
    host_ips = _host_ips(paths, host_ref)
    scored = []
    for p in paths:
        steps = sorted(p["path_sequence"], key=lambda s: s["step"])
        target = steps[-1]["target_host"]
        cves = [{"id": s["exploited_cve"].upper(), **lookup_cve(s["exploited_cve"], vuln_ref)} for s in steps]
        privilege = p.get("privilege") or steps[-1].get("privilege_gained")

        asset = asset_value(p, target, host_ips)
        vuln = vuln_component(cves)
        chain = chain_component(len(steps), privilege)
        score = WEIGHTS["vuln"] * vuln + WEIGHTS["asset"] * asset["value"] + WEIGHTS["chain"] * chain

        scored.append({
            "path": p, "steps": steps, "cves": cves, "target": target, "privilege": privilege,
            "asset": asset, "score": round(score, 1), "level": risk_level(score),
            "breakdown": {"Vuln": round(vuln, 1), "Asset": round(asset["value"], 1), "Chain": round(chain, 1)},
        })
    scored.sort(key=lambda r: r["score"], reverse=True)
    for i, r in enumerate(scored, start=1):
        r["priority"] = i
    return scored