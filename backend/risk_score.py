from __future__ import annotations

import math

KEV_BONUS = 15              # Section 4.5.2: +15 when any CVE on the path is in CISA KEV
PRIVILEGE_BONUS = 20        # Section 4.5.2: +20 for Administrator / Domain_Admin
HIGH_PRIVILEGES = {"administrator", "domain_admin"}
WEIGHTS = {"vuln": 0.40, "asset": 0.35, "chain": 0.25}


def vuln_component(cves: list[dict]) -> float:
    """Vulnerability Component (0 to 100)."""
    scores = [c["cvss"] for c in cves]
    kev = KEV_BONUS if any(c.get("kev") for c in cves) else 0
    return min(100.0, 10.0 * (0.6 * max(scores) + 0.4 * sum(scores) / len(scores)) + kev)


def chain_component(hops: int, privilege: str | None) -> float:
    """Attack Chain Component (0 to 100)."""
    hops = max(hops, 1)
    bonus = PRIVILEGE_BONUS if (privilege or "").strip().lower() in HIGH_PRIVILEGES else 0
    return min(100.0, 80.0 / hops + bonus)


def contextual_risk_score(vuln: float, asset_val: float, chain: float) -> float:
    """Contextual Risk Score = 0.40*Vuln + 0.35*Asset + 0.25*Chain."""
    return (
        WEIGHTS["vuln"] * vuln
        + WEIGHTS["asset"] * asset_val
        + WEIGHTS["chain"] * chain
    )


def risk_level(score: float) -> str:
    """Table 4.3 - Round to nearest whole number, then assign High / Medium / Low."""
    rounded = math.floor(score + 0.5)
    if rounded >= 70:
        return "High"
    if rounded >= 40:
        return "Medium"
    return "Low"