"""A SIMPLE analysis so you can see the UI working with the engine's JSON.

This is NOT the final backend. It uses easy rules instead of your FYP formulas,
Groq and Neo4j. Later, replace it with your real backend and delete this file.
"""
from __future__ import annotations

import ipaddress

MGMT_SUBNET = ipaddress.ip_network("10.0.99.0/24")   # scripts must never block this subnet

# Small built-in CVE table, because the engine JSON has no CVSS or port.
# cve: (name, cvss, known_exploited, port, hardening command or None)
CVE_DB = {
    "CVE-2019-0708": ("BlueKeep (RDP)", 9.8, True, 3389,
                      "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' "
                      "-Name UserAuthentication -Value 1"),
    "CVE-2020-1472": ("Zerologon (Netlogon)", 10.0, True, 135,
                      "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters' "
                      "-Name FullSecureChannelProtection -Value 1"),
    "CVE-2017-0144": ("EternalBlue (SMBv1)", 8.1, True, 445,
                      "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"),
    "CVE-2020-0796": ("SMBGhost (SMBv3)", 10.0, True, 445,
                      "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' "
                      "-Name DisableCompression -Value 1 -Type DWORD"),
    "CVE-2021-34527": ("PrintNightmare", 8.8, True, 445, "Stop-Service -Name Spooler -Force"),
    "CVE-2021-44228": ("Log4Shell", 10.0, True, 443, None),
    "CVE-2021-26855": ("ProxyLogon (Exchange)", 9.1, True, 443, None),
    "CVE-2021-41773": ("Apache path traversal", 7.5, True, 443, None),
    "CVE-2018-13379": ("Fortinet VPN path traversal", 9.8, True, 443, None),
    "CVE-2016-2183": ("SWEET32 (TLS)", 7.5, False, 443, None),
    "CVE-2023-48795": ("Terrapin (SSH)", 5.9, False, 22, None),
}
UNKNOWN_CVE = ("Unknown vulnerability", 5.0, False, None, None)

PRIV_ESC_CVES = {"CVE-2020-1472", "CVE-2021-34527"}


# ------------------------------------------------------------------ helpers
def _cve(cve_id: str) -> tuple:
    return CVE_DB.get(cve_id.upper(), UNKNOWN_CVE)


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None          # e.g. "External_Attacker"


def _is_critical(name: str) -> bool:
    name = name.lower()
    return any(word in name for word in ("domain", "dc", "database", "db", "sql"))


def _score(steps: list[dict], target: str) -> float:
    cves = [_cve(s["exploited_cve"]) for s in steps]
    avg_cvss = sum(c[1] for c in cves) / len(cves)
    kev_bonus = 10 if any(c[2] for c in cves) else 0
    target_bonus = 15 if _is_critical(target) else 5
    return round(min(100, avg_cvss * 7.5 + kev_bonus + target_bonus), 1)


def _level(score: float) -> str:
    if score >= 80:
        return "High"
    if score >= 60:
        return "Medium"
    return "Low"


def _impact(target: str) -> str:
    name = target.lower()
    if "domain" in name or "dc" in name:
        return "Domain compromise, credential theft"
    if "database" in name or "db" in name or "sql" in name:
        return "Data breach, service disruption"
    return "Unauthorised access, service disruption"


def _mitre(steps: list[dict]) -> list[dict]:
    out, seen = [], set()
    for s in steps:
        if s["exploited_cve"].upper() in PRIV_ESC_CVES:
            m = ("TA0004", "Privilege Escalation", "T1068")
        elif _ip(s["source_ip"]) is None:            # comes from outside
            m = ("TA0001", "Initial Access", "T1190")
        else:
            m = ("TA0008", "Lateral Movement", "T1210")
        if m[2] not in seen:
            seen.add(m[2])
            out.append({"tactic_id": m[0], "tactic_name": m[1], "technique_id": m[2]})
    return out


# ------------------------------------------------------------------ script
def _script(path_id: str, steps: list[dict]) -> dict:
    lines = [f"# Remediation for {path_id}", "# Review before deployment. Not executed automatically.", ""]
    for s in steps:
        cve_id = s["exploited_cve"].upper()
        name, _, _, port, fix = _cve(cve_id)
        lines.append(f"# Step {s['step']}: {s['source_ip']} -> {s['target_host']} ({cve_id} {name})")
        lines.append(f"# Run on {s['target_host']}. Apply the vendor patch for {cve_id}.")
        if fix:
            lines.append(fix)
        if port:
            remote = s["source_ip"] if _ip(s["source_ip"]) else "Any"
            lines += [f'New-NetFirewallRule -DisplayName "Block {cve_id} from {s["source_ip"]}" `',
                      f"  -Direction Inbound -LocalPort {port} -Protocol TCP -RemoteAddress {remote} -Action Block"]
        lines.append("")
    code = "\n".join(lines).rstrip() + "\n"
    checks, issues = _check(code)
    script_id = path_id.replace("AP", "RS", 1) if path_id.upper().startswith("AP") else f"RS-{path_id}"
    return {"script_id": script_id, "language": "PowerShell", "checks": checks, "issues": issues, "code": code}


def _check(code: str) -> tuple[dict, list[str]]:
    """Very small Syntax / Parameter / Safety check."""
    issues = []
    commands = [c.strip() for c in code.replace("`\n", " ").splitlines() if c.strip() and not c.startswith("#")]

    syntax = all(c.split()[0].count("-") == 1 for c in commands)
    if not syntax:
        issues.append("Syntax: a command is not in Verb-Noun format")

    parameter = True
    for c in commands:
        if "-LocalPort" in c:
            port = c.split("-LocalPort")[1].split()[0]
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                parameter = False
                issues.append(f"Parameter: invalid port {port}")

    safety = True
    for c in commands:
        if "-RemoteAddress" in c and "-Action Block" in c:
            address = c.split("-RemoteAddress")[1].split()[0]
            if address != "Any" and ipaddress.ip_network(address, strict=False).overlaps(MGMT_SUBNET):
                safety = False
                issues.append(f"Safety: blocks {address} in the management subnet {MGMT_SUBNET} (admin lock-out)")

    return {"Syntax": syntax, "Parameter": parameter, "Safety": safety}, issues


# ------------------------------------------------------------------ main
def analyse(data: dict, progress=lambda msg: None) -> list[dict]:
    """data = {"attack_paths": [engine path, engine path, ...]}"""
    results = []
    progress("Calculating risk scores")
    for path in data["attack_paths"]:
        pid = path["attack_path_id"]
        steps = sorted(path["path_sequence"], key=lambda s: s["step"])
        nodes = [steps[0]["source_ip"]] + [s["target_host"] for s in steps]
        score = _score(steps, nodes[-1])
        level = _level(score)
        cves = ", ".join(f"{s['exploited_cve']} ({_cve(s['exploited_cve'])[0]})" for s in steps)
        status = f" The engine reports: {path['status']}." if path.get("status") else ""

        results.append({
            "path_id": pid,
            "nodes": nodes,
            "score": score,
            "level": level,
            "explanation": (f"An attacker can move from {nodes[0]} to {nodes[-1]} in {len(steps)} hop(s) "
                            f"by exploiting {cves}.{status} This is rated {level.lower()} risk because of the "
                            f"vulnerability severity and the value of {nodes[-1]}."),
            "impact": _impact(nodes[-1]),
            "mitre": _mitre(steps),
            "script": _script(pid, steps),
        })
    progress("Mapping MITRE ATT&CK and generating scripts")
    return sorted(results, key=lambda r: r["score"], reverse=True)