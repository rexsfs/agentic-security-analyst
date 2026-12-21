"""Section 4.5.3 - Attack Path Prioritisation (orchestrates asset_value and risk_score)."""
from __future__ import annotations

from backend.asset_value import calculate_asset_value, role_score, zone_score
from backend.reference import lookup_cve
from backend.risk_score import (
    WEIGHTS,
    chain_component,
    contextual_risk_score,
    risk_level,
    vuln_component,
)

__all__ = [
    "WEIGHTS",
    "calculate_asset_value",
    "role_score",
    "zone_score",
    "vuln_component",
    "chain_component",
    "contextual_risk_score",
    "risk_level",
    "rank_paths",
]

def _host_ips(paths: list[dict], reference: dict[str, str]) -> dict[str, str]:
    """Case-insensitive merge of hosts.json and step source_ips, warning on conflicts/duplicates."""
    ips: dict[str, str] = {}
    ip_owner: dict[str, str] = {}

    for host, ip in reference.items():
        key = host.strip().lower()
        ips[key] = ip
        if ip in ip_owner and ip_owner[ip] != key:
            print(f"[risk] WARNING: IP {ip} is assigned to both '{ip_owner[ip]}' and '{host}' in hosts.json")
        ip_owner.setdefault(ip, key)

    for p in paths:
        pid = p.get("attack_path_id", "unknown")
        steps = sorted(p["path_sequence"], key=lambda s: s["step"])
        for prev, cur in zip(steps, steps[1:]):
            host = prev["target_host"]
            key = host.strip().lower()
            src_ip = cur["source_ip"]
            if key in ips and ips[key] != src_ip:
                print(f"[risk] WARNING ({pid}): '{host}' is {ips[key]} in hosts.json but {src_ip} in JSON")
            elif key not in ips:
                if src_ip in ip_owner and ip_owner[src_ip] != key:
                    print(f"[risk] WARNING ({pid}): '{host}' reported IP {src_ip}, already owned by '{ip_owner[src_ip]}'")
                ips[key] = src_ip
                ip_owner.setdefault(src_ip, key)

        final_host = steps[-1]["target_host"]
        if final_host.strip().lower() not in ips:
            print(f"[risk] WARNING ({pid}): final target '{final_host}' not found in hosts.json (zone defaults to Unknown=10)")

    return ips

def rank_paths(paths: list[dict], host_ref: dict[str, str], vuln_ref: dict[str, dict]) -> list[dict]:
    """Score every path, then sort highest to lowest and assign priority + risk level (Figure 4.11)."""
    host_ips = _host_ips(paths, host_ref)
    scored = []
    for p in paths:
        steps = sorted(p["path_sequence"], key=lambda s: s["step"])
        target = steps[-1]["target_host"]
        cves = [{"id": s["exploited_cve"].upper(), **lookup_cve(s["exploited_cve"], vuln_ref)} for s in steps]
        privilege = p.get("privilege") or steps[-1].get("privilege_gained")

        asset = calculate_asset_value(p, target, host_ips)
        vuln = vuln_component(cves)
        chain = chain_component(len(steps), privilege)
        score = contextual_risk_score(vuln, asset["value"], chain)

        scored.append({
            "path": p,
            "steps": steps,
            "cves": cves,
            "target": target,
            "privilege": privilege,
            "asset": asset,
            "score": round(score, 1),
            "level": risk_level(score),
            "breakdown": {
                "Vuln": round(vuln, 1),
                "Asset": round(asset["value"], 1),
                "Chain": round(chain, 1),
            },
        })
    scored.sort(key=lambda r: r["score"], reverse=True)
    for i, r in enumerate(scored, start=1):
        r["priority"] = i
    return scored