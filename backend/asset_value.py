"""Section 4.5.1 - Asset Value Calculation (Role Score + Zone Score or Engine Criticality)."""
from __future__ import annotations

import ipaddress
import re

# Table 4.1 - Host Role Tiers (highest matching tier wins)
ROLE_TIERS = [
    (70, "Core Infrastructure", {"dc", "controller", "db", "database", "fin", "finance", "cust", "customer"}),
    (55, "Management", {"admin", "jump"}),
    (35, "Internal Service", {"app", "file", "mail"}),
    (15, "Endpoint / Perimeter", {"web", "pc", "laptop", "print"}),
]
DEFAULT_ROLE = (15, "Endpoint / Perimeter")

# Generic words excluded from keyword-based host lookup to avoid false matches
GENERIC_HOST_TOKENS = {"server", "host", "node", "machine", "system", "srv", "pc"}

# Table 4.2 - Network Zones and Zone Scores
ZONES = [
    (ipaddress.ip_network("10.0.1.0/24"), "Secure_Server_Zone", 30),
    (ipaddress.ip_network("10.0.0.0/24"), "Internal_Network", 20),
    (ipaddress.ip_network("192.168.1.0/24"), "DMZ", 10),
]
UNKNOWN_ZONE = ("Unknown", 10)

# Midpoints of Table 4.3 ranges when engine supplies High / Medium / Low
CRITICALITY_LEVELS = {"high": 85.0, "medium": 55.0, "low": 20.0}


def _tokens(hostname: str) -> set[str]:
    """Split hostname on separators, strip trailing digits, and drop empty tokens."""
    return {
        clean
        for part in re.split(r"[-_.\s]+", hostname.strip().lower())
        if part and (clean := re.sub(r"\d+$", "", part))
    }


def role_score(hostname: str) -> tuple[int, str]:
    """Match whole hostname tokens against Table 4.1 and return (score, tier_name)."""
    tokens = _tokens(hostname)
    for score, tier, keywords in ROLE_TIERS:
        if tokens & keywords:
            return score, tier
    return DEFAULT_ROLE


def zone_score(ip: str | None) -> tuple[str, int]:
    """Map a host IP (e.g. '10.0.1.20') or range (e.g. '10.0.1.x') to Table 4.2."""
    if not ip:
        return UNKNOWN_ZONE
    raw = str(ip).strip().lower()
    if raw.endswith((".x", ".*")):
        raw = raw[:-1] + "0/24"
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return UNKNOWN_ZONE
    for zone_net, name, score in ZONES:
        if net.version == zone_net.version and net.subnet_of(zone_net):
            return name, score
    return UNKNOWN_ZONE


def resolve_host_ip(target: str, host_ips: dict[str, str]) -> tuple[str | None, str | None, str]:
    """Resolve target IP using exact match first, then unique keyword overlap.

    Returns (matched_hostname, ip, match_type) where match_type is one of:
    'exact', 'keyword', 'ambiguous', or 'none'.
    """
    target_key = target.strip().lower()
    normalized = {k.strip().lower(): (k, v) for k, v in host_ips.items()}

    # 1. Exact case-insensitive match
    if target_key in normalized:
        host, ip = normalized[target_key]
        return host, ip, "exact"

    # 2. Unique keyword overlap (excluding generic host tokens)
    target_tokens = _tokens(target) - GENERIC_HOST_TOKENS
    if target_tokens:
        best_overlap = 0
        candidates: list[tuple[str, str]] = []
        for host, ip in host_ips.items():
            overlap = len(target_tokens & (_tokens(host) - GENERIC_HOST_TOKENS))
            if overlap > best_overlap:
                best_overlap = overlap
                candidates = [(host, ip)]
            elif overlap == best_overlap and overlap > 0:
                candidates.append((host, ip))

        if len(candidates) == 1:
            host, ip = candidates[0]
            print(f"[asset_value] Keyword match: '{target}' -> '{host}' ({ip})")
            return host, ip, "keyword"
        if len(candidates) > 1:
            names = ", ".join(h for h, _ in candidates)
            print(f"[asset_value] WARNING: '{target}' is ambiguous across [{names}]; zone defaults to Unknown=10")
            return None, None, "ambiguous"

    print(f"[asset_value] WARNING: '{target}' not found in hosts.json; zone defaults to Unknown=10")
    return None, None, "none"


def engine_criticality(path: dict) -> float | None:
    """Use criticality supplied by the Attack Path Discovery Engine (1-100 or High/Medium/Low)."""
    value = path.get("target_criticality", path.get("criticality"))
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and 1 <= value <= 100:
        return float(value)
    if isinstance(value, str):
        return CRITICALITY_LEVELS.get(value.strip().lower())
    return None


def calculate_asset_value(path: dict, target: str, host_ips: dict[str, str]) -> dict:
    """Compute Asset Value (25-100 via Role + Zone, or 1-100 via Engine criticality)."""
    role, tier = role_score(target)
    matched_host, ip, match_type = resolve_host_ip(target, host_ips)
    zone, zscore = zone_score(ip)
    crit = engine_criticality(path)
    if crit is not None:
        return {
            "value": crit,
            "source": "Engine criticality",
            "role": role,
            "tier": tier,
            "zone": zone,
            "zone_score": zscore,
            "matched_host": matched_host,
            "ip_match": match_type,
        }
    return {
        "value": float(role + zscore),
        "source": "Role + Zone",
        "role": role,
        "tier": tier,
        "zone": zone,
        "zone_score": zscore,
        "matched_host": matched_host,
        "ip_match": match_type,
    }