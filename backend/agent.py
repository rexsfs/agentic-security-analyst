"""Agentic AI Module (Section 4.1.2): LLM explanation, MITRE ATT&CK mapping,
remediation script generation and the validate -> correct loop (max 3 attempts).

Uses Groq when GROQ_API_KEY is set in .env. Without a key it still works:
template explanations and a rule-based "corrector" stand in for the LLM.
Scripts are never executed.
"""
from __future__ import annotations

import ipaddress
import os
import re

MAX_ATTEMPTS = 3
APPROVED_VERBS = {"Set", "New", "Stop", "Start", "Restart", "Disable", "Enable", "Remove", "Add", "Get", "Update"}


def _mgmt_subnet():
    try:
        return ipaddress.ip_network(os.getenv("MGMT_SUBNET", "10.0.99.0/24"), strict=False)
    except ValueError:
        return ipaddress.ip_network("10.0.99.0/24")


# ------------------------------------------------------------------ LLM (Groq)
_client = None


def llm_enabled() -> bool:
    return bool(os.getenv("GROQ_API_KEY"))


def _ask_llm(system: str, user: str) -> str | None:
    """One chat call to Groq. Returns None if there is no key or the call fails."""
    global _client
    if not llm_enabled():
        return None
    try:
        if _client is None:
            from groq import Groq
            _client = Groq(api_key=os.getenv("GROQ_API_KEY"), timeout=30)
        resp = _client.chat.completions.create(
            model=os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"), temperature=0.2,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}])
        return (resp.choices[0].message.content or "").strip() or None
    except Exception as exc:  # noqa: BLE001 - network / quota / bad key -> fall back
        print(f"[agent] Groq call failed, using fallback: {exc}")
        return None


# ------------------------------------------------------------------ explanation (FR08)
def _impact(tier: str, target: str) -> str:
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
    """Returns (explanation, source)."""
    nodes = [r["steps"][0]["source_ip"]] + [s["target_host"] for s in r["steps"]]
    cve_text = ", ".join(f"{c['id']} ({c['name']}, CVSS {c['cvss']}{', KEV' if c.get('kev') else ''})" for c in r["cves"])
    b = r["breakdown"]

    prompt = (
        "Explain this enterprise attack path to a security administrator in 3-4 plain-English sentences. "
        "Say how the attack works, the potential impact, and why it got this risk level. No markdown, no lists.\n\n"
        f"Attack path: {' -> '.join(nodes)}\n"
        f"Exploited vulnerabilities: {cve_text}\n"
        f"Target asset: {r['target']} ({r['asset']['tier']}, zone {r['asset']['zone']}, asset value {b['Asset']})\n"
        f"Privilege gained: {r['privilege'] or 'unknown'}\n"
        f"Engine status: {r['path'].get('status', 'unknown')}\n"
        f"Contextual risk score: {r['score']}/100 ({r['level']}), Vuln {b['Vuln']}, Asset {b['Asset']}, Chain {b['Chain']}"
    )
    text = _ask_llm("You are a SOC analyst assistant. Be accurate and concise.", prompt)
    if text:
        return text, "Groq LLM"

    kev = " Some of these are known to be exploited in the wild (CISA KEV)." if any(c.get("kev") for c in r["cves"]) else ""
    return (f"An attacker can move from {nodes[0]} to {r['target']} in {len(r['steps'])} hop(s) by exploiting "
            f"{cve_text}.{kev} {r['target']} is a {r['asset']['tier'].lower()} asset, so a successful attack could "
            f"lead to {_impact(r['asset']['tier'], r['target']).lower()}. It is rated {r['level'].lower()} risk "
            f"({r['score']}/100) because of the vulnerability severity, the value of the target and how short the "
            f"attack chain is."), "Template (LLM not available)"


# ------------------------------------------------------------------ MITRE ATT&CK (FR09)
def map_mitre(r: dict) -> list[dict]:
    out, seen = [], set()
    for step, cve in zip(r["steps"], r["cves"]):
        source_is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", step["source_ip"]))
        if cve.get("privesc"):
            m = ("TA0004", "Privilege Escalation", "T1068")
        elif not source_is_ip:
            m = ("TA0001", "Initial Access", "T1190")
        else:
            m = ("TA0008", "Lateral Movement", "T1210")
        if m[2] not in seen:
            seen.add(m[2])
            out.append({"tactic_id": m[0], "tactic_name": m[1], "technique_id": m[2]})
    if r["privilege"]:
        out.append({"tactic_id": "TA0004", "tactic_name": "Privilege Escalation", "technique_id": "T1078"})
    return out


# ------------------------------------------------------------------ script generation (FR10)
def generate_script(r: dict) -> str:
    lines = []
    for step, cve in zip(r["steps"], r["cves"]):
        lines.append(f"# Step {step['step']}: {step['source_ip']} -> {step['target_host']} ({cve['id']} {cve['name']})")
        lines.append(f"# Run on {step['target_host']}. Apply the vendor patch for {cve['id']}.")
        if cve.get("fix"):
            lines.append(cve["fix"])
        if cve.get("port"):
            src = step["source_ip"]
            remote = src if re.match(r"^\d+\.\d+\.\d+\.\d+$", src) else "Any"
            lines += [f'New-NetFirewallRule -DisplayName "Block {cve["id"]} from {src}" `',
                      f"  -Direction Inbound -LocalPort {cve['port']} -Protocol TCP -RemoteAddress {remote} -Action Block"]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ------------------------------------------------------------------ validation (FR11, NFR03)
def _commands(code: str) -> list[tuple[int, str]]:
    """(line number, full command) with backtick line continuations joined."""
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
    m = re.search(rf"-{name}\s+(\"[^\"]*\"|'[^']*'|\S+)", cmd)
    return m.group(1).strip("\"'") if m else None

def validate(code: str, locked: tuple[str, ...] = ()) -> tuple[dict, list[str]]:
    """locked = vendor patch commands that must stay in the script unchanged."""
    issues = {"Syntax": [], "Parameter": [], "Safety": []}
    present = {line.strip() for line in code.splitlines()}
    for cmd in locked:
        if cmd.strip() not in present:
            issues["Parameter"].append(f"vendor patch command was removed or changed: {cmd.strip()}")
    mgmt = _mgmt_subnet()
    for n, cmd in _commands(code):
        verb_noun = cmd.split()[0]
        if not re.match(r"^[A-Z][a-z]+-[A-Za-z]+$", verb_noun) or verb_noun.split("-")[0] not in APPROVED_VERBS:
            issues["Syntax"].append(f"line {n}: '{verb_noun}' is not an approved PowerShell Verb-Noun command")
        if cmd.count('"') % 2 or cmd.count("'") % 2:
            issues["Syntax"].append(f"line {n}: unbalanced quotes")

        if verb_noun == "New-NetFirewallRule":
            port, action = _param(cmd, "LocalPort"), _param(cmd, "Action")
            direction, remote = _param(cmd, "Direction"), _param(cmd, "RemoteAddress")
            if port is None or not port.isdigit() or not 1 <= int(port) <= 65535:
                issues["Parameter"].append(f"line {n}: invalid port '{port}'")
            if action not in ("Allow", "Block"):
                issues["Parameter"].append(f"line {n}: -Action must be Allow or Block")
            if direction not in ("Inbound", "Outbound"):
                issues["Parameter"].append(f"line {n}: -Direction must be Inbound or Outbound")
            net = None
            if remote and remote != "Any":
                try:
                    net = ipaddress.ip_network(remote, strict=False)
                except ValueError:
                    issues["Parameter"].append(f"line {n}: invalid -RemoteAddress '{remote}'")
            if action == "Block" and net is not None and net.overlaps(mgmt):
                issues["Safety"].append(f"line {n}: rule blocks {remote} in management subnet {mgmt} (admin lock-out)")

    checks = {k: not v for k, v in issues.items()}
    return checks, [f"{k}: {msg}" for k, v in issues.items() for msg in v]


# ------------------------------------------------------------------ correction (agent loop)
def _rule_based_fix(code: str, locked: tuple[str, ...] = ()) -> str:
    """Fallback corrector when no LLM is available: drop the unsafe / invalid commands.
    Locked vendor patch commands are never dropped."""
    _, issues = validate(code, locked)
    locked_set = {c.strip() for c in locked}
    bad_lines = {int(m.group(1)) for i in issues if (m := re.search(r"line (\d+)", i))}
    lines = code.splitlines()
    bad_lines = {n for n in bad_lines if lines[n - 1].strip() not in locked_set}
    out, skip = [], False
    for n, raw in enumerate(code.splitlines(), start=1):
        if n in bad_lines or skip:
            if n in bad_lines:
                out.append(f"# Removed by validator feedback (line {n}): restrict this host with an allow-list instead.")
            skip = raw.rstrip().endswith("`")
            continue
        out.append(raw)
    return "\n".join(out).rstrip() + "\n"


def _llm_fix(code: str, issues: list[str], locked: tuple[str, ...] = ()) -> str | None:
    keep = ("\nThese vendor patch commands must stay exactly as they are (do not remove or rewrite them):\n"
            + "\n".join(locked)) if locked else ""
    text = _ask_llm(
        "You correct PowerShell remediation scripts. Reply with ONLY the corrected script, no markdown fences, "
        "no explanations. Keep '#' comments. Use only approved Verb-Noun cmdlets (New-NetFirewallRule, "
        f"Set-ItemProperty, Set-SmbServerConfiguration, Stop-Service, Disable-*). Never block {_mgmt_subnet()}." + keep,
        "Validation errors:\n- " + "\n- ".join(issues) + "\n\nScript:\n" + code)
    if not text:
        return None
    return re.sub(r"^```\w*\n?|```$", "", text.strip(), flags=re.MULTILINE).strip() + "\n"


def remediate(r: dict, script_id: str, progress=lambda msg: None) -> dict:
    """Generate -> validate -> send errors back to the agent -> retry, up to MAX_ATTEMPTS."""
    code = generate_script(r)
    locked = tuple(c["fix"] for c in r["cves"] if c.get("fix"))   # from the vendor advisory
    history = []
    for attempt in range(1, MAX_ATTEMPTS + 1):
        checks, issues = validate(code, locked)
        history.append({"attempt": attempt, "passed": all(checks.values()), "issues": issues})
        if all(checks.values()) or attempt == MAX_ATTEMPTS:
            break
        progress(f"{script_id}: attempt {attempt} failed validation, sending errors back to the agent")
        code = _llm_fix(code, issues, locked) or _rule_based_fix(code, locked)
    return {"script_id": script_id, "language": "PowerShell", "checks": checks, "issues": issues,
            "code": code, "attempts": len(history), "history": history}


def impact(r: dict) -> str:
    return _impact(r["asset"]["tier"], r["target"])