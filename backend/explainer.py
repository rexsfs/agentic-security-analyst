"""FR08 - Plain-English risk explanation and business impact summary."""
from __future__ import annotations

import re

from backend.llm import ask_llm


def _cve_label(cve: dict) -> str:
    return cve.get("name") or cve["id"]


def impact(r: dict) -> str:
    tier, target = r["asset"]["tier"], r["target"]
    name = target.lower()
    if "controller" in name or re.search(r"(^|_)dc(_|$)", name):
        return "Domain compromise, credential theft"
    if tier == "Core Infrastructure":
        return "Data breach, service disruption"
    if tier == "Management":
        return "Loss of administrative control"
    if tier == "Internal Service":
        return "Unauthorised access to internal services"
    return "Foothold for further attacks"


def explain(r: dict) -> tuple[str, str]:
    """Return (explanation_text, source_label)."""
    nodes = [r["steps"][0]["source_ip"]] + [s["target_host"] for s in r["steps"]]
    cve_text = ", ".join(
        f"{c['id']} ({_cve_label(c)}, CVSS {c['cvss']}{', KEV' if c.get('kev') else ''})"
        for c in r["cves"]
    )
    b = r["breakdown"]
    priv_text = r.get("privilege") or "Not specified by discovery engine"

    prompt = (
        "Explain this enterprise attack path to a security administrator in 3-4 plain-English sentences. "
        "Say how the attack works, the potential impact, and why it got this risk level. "
        "Do not invent privilege levels that are not stated. No markdown, no lists.\n\n"
        f"Attack path: {' -> '.join(nodes)}\n"
        f"Exploited vulnerabilities: {cve_text}\n"
        f"Target asset: {r['target']} ({r['asset']['tier']}, zone {r['asset']['zone']}, asset value {b['Asset']})\n"
        f"Privilege gained: {priv_text}\n"
        f"Engine status: {r['path'].get('status', 'unknown')}\n"
        f"Contextual risk score: {r['score']}/100 ({r['level']}), Vuln {b['Vuln']}, Asset {b['Asset']}, Chain {b['Chain']}"
    )
    text = ask_llm("You are a SOC analyst assistant. Be accurate and concise.", prompt)
    if text:
        return text, "Groq LLM"

    kev = (
        " Some of these are known to be exploited in the wild (CISA KEV)."
        if any(c.get("kev") for c in r["cves"]) else ""
    )
    return (
        f"An attacker can move from {nodes[0]} to {r['target']} in {len(r['steps'])} hop(s) by exploiting "
        f"{cve_text}.{kev} {r['target']} is a {r['asset']['tier'].lower()} asset, so a successful attack could "
        f"lead to {impact(r).lower()}. It is rated {r['level'].lower()} risk ({r['score']}/100) because of "
        "the vulnerability severity, the value of the target and how short the attack chain is."
    ), "Template (LLM not available)"