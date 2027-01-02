"""FR10 & FR11 - PowerShell / Firewall CLI script generation and 3-attempt correction loop."""
from __future__ import annotations

import re

from backend.llm import ask_llm, llm_enabled, strip_fences
from backend.validator import commands, mgmt_subnet, norm, validate

MAX_ATTEMPTS = 3


def _cve_label(cve: dict) -> str:
    return cve.get("name") or cve["id"]


def _format_mitre(mitre: list[dict] | None) -> str:
    if not mitre:
        return ""
    return ", ".join(
        f"{m['tactic_id']} {m['tactic_name']} ({m['technique_id']})"
        for m in mitre
        if m.get("tactic_id") and m.get("technique_id")
    )


def _generate_template_script(r: dict, mitre: list[dict] | None = None) -> str:
    mitre_line = _format_mitre(mitre)
    lines = [
        f"# Remediation draft for {r['path']['attack_path_id']} -> {r['target']} (DO NOT auto-execute)",
        "# Review manually. Where both Option A and Option B appear, run the one matching your OS/CLI.",
    ]
    if mitre_line:
        lines.append(f"# MITRE ATT&CK: {mitre_line}")
    lines.append("")
    for step, cve in zip(r["steps"], r["cves"]):
        lines.append(f"# Step {step['step']}: {step['source_ip']} -> {step['target_host']} ({cve['id']} {_cve_label(cve)})")
        lines.append(f"# Target host: {step['target_host']}. Apply the vendor patch for {cve['id']}.")
        if cve.get("fix"):
            lines.append(cve["fix"])
        if cve.get("port"):
            src = step["source_ip"]
            is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", src))
            ps_remote = src if is_ip else "Any"
            cli_remote = src if is_ip else "any"
            lines += [
                "# Option A: PowerShell firewall rule",
                f'New-NetFirewallRule -DisplayName "Block {cve["id"]} from {src}" `',
                f"  -Direction Inbound -LocalPort {cve['port']} -Protocol TCP -RemoteAddress {ps_remote} -Action Block",
                "# Option B: Firewall CLI (netsh) - use instead of Option A on CMD/legacy hosts",
                f'netsh advfirewall firewall add rule name="Block {cve["id"]} from {src}" '
                f"dir=in action=block protocol=TCP localport={cve['port']} remoteip={cli_remote}",
            ]
        elif not cve.get("fix"):
            lines += [
                f"# No local vendor fix or port metadata found for {cve['id']}; verify installed patches first.",
                "Get-HotFix",
            ]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _llm_generate_script(
    r: dict, locked: tuple[str, ...], mitre: list[dict] | None = None
) -> str | None:
    step_lines = [
        f"Step {step['step']}: {step['source_ip']} -> {step['target_host']} via {cve['id']} "
        f"({_cve_label(cve)}, port={cve.get('port') or 'unknown'}, has_fix={bool(cve.get('fix'))})"
        for step, cve in zip(r["steps"], r["cves"])
    ]
    keep = ("\nKeep these exact vendor patch commands unchanged:\n" + "\n".join(locked)) if locked else ""
    mitre_line = _format_mitre(mitre)
    mitre_ctx = f"\nMapped MITRE ATT&CK techniques: {mitre_line}" if mitre_line else ""
    prompt = (
        "Draft a concise, safe remediation script aligned to the mapped MITRE ATT&CK techniques using approved "
        "PowerShell Verb-Noun cmdlets (e.g. New-NetFirewallRule, Set-ItemProperty, Stop-Service, Get-HotFix) "
        "and/or Firewall CLI (`netsh advfirewall firewall add rule ...`, `iptables`, or `ufw`).\n"
        f"Never block the management subnet {mgmt_subnet()} and NEVER use 0.0.0.0/0, 10.0.0.0/8, or 10.0.0.0/16 "
        "in a Block rule (they overlap the management subnet; for External_Attacker use -RemoteAddress Any "
        "in PowerShell or remoteip=any in netsh, or block only the exact single non-management source IP).\n"
        "Every New-NetFirewallRule must include -Direction Inbound|Outbound, -Action Allow|Block, "
        "-Protocol TCP|UDP|Any, -LocalPort <1-65535 or Any>, and -RemoteAddress <single IP/CIDR or Any>. "
        "Do NOT use sudo, PowerShell variables ($...), Write-Host, if/foreach blocks, or Invoke-Expression. "
        "Copy any locked vendor patch command verbatim on its own line with exact single quotes and no extra flags.\n"
        "Include '#' comments marking target host, step, and mapped MITRE ATT&CK techniques. "
        "Reply with ONLY the script, no markdown fences, no prose." + keep + "\n\n"
        "Attack path steps:\n" + "\n".join(step_lines) + mitre_ctx
    )
    text = ask_llm("You are a defensive security engineer drafting safe remediation scripts.", prompt)
    return (strip_fences(text) + "\n") if text else None


def generate_script(r: dict, mitre: list[dict] | None = None) -> str:
    """Use template when local fix/port metadata exists; invoke Groq LLM for NVD-only CVEs."""
    locked = tuple(c["fix"] for c in r["cves"] if c.get("fix"))
    needs_llm = any(not c.get("fix") and not c.get("port") for c in r["cves"])
    if needs_llm and llm_enabled():
        generated = _llm_generate_script(r, locked, mitre=mitre)
        if generated:
            return generated
    return _generate_template_script(r, mitre=mitre)


def _rule_based_fix(code: str, locked: tuple[str, ...] = ()) -> str:
    """Fallback corrector when Groq is unavailable: drop invalid/unsafe lines, keep locked fixes.
    Does not inject Get-HotFix to mask a script whose remediation commands were all removed.
    """
    _, issues = validate(code, locked)
    if not commands(code):
        return code if not locked else (code.rstrip() + "\n" + "\n".join(locked) + "\n")

    locked_norms = {norm(c) for c in locked if c.strip()}
    lines = code.splitlines()
    bad_lines = {int(m.group(1)) for i in issues if (m := re.search(r"line (\d+)", i))}
    bad_lines = {
        n for n in bad_lines
        if 1 <= n <= len(lines) and norm(lines[n - 1]) not in locked_norms
    }

    out, skip = [], False
    for n, raw in enumerate(lines, start=1):
        if n in bad_lines or skip:
            if n in bad_lines:
                out.append(
                    f"# Removed by validator feedback (line {n}): manual review required."
                )
            skip = raw.rstrip().endswith("`")
            continue
        out.append(raw)
    return "\n".join(out).rstrip() + "\n"


def _llm_fix(
    code: str,
    issues: list[str],
    locked: tuple[str, ...] = (),
    mitre: list[dict] | None = None,
) -> str | None:
    keep = (
        "\nThese vendor patch commands must stay exactly as they are (do not remove or rewrite them):\n"
        + "\n".join(locked)
        if locked else ""
    )
    mitre_line = _format_mitre(mitre)
    mitre_ctx = f"Mapped MITRE ATT&CK techniques: {mitre_line}\n\n" if mitre_line else ""
    text = ask_llm(
        "You correct PowerShell and Firewall CLI remediation scripts. Reply with ONLY the corrected script, "
        "no markdown fences, no explanations. Keep '#' comments. Use only approved PowerShell Verb-Noun cmdlets "
        "(New-NetFirewallRule, Set-ItemProperty, Set-SmbServerConfiguration, Stop-Service, Disable-*, Get-HotFix) "
        "or Firewall CLI commands (netsh advfirewall firewall, iptables, ufw). Never block "
        f"{mgmt_subnet()} and NEVER use 0.0.0.0/0, 10.0.0.0/8, or 10.0.0.0/16 in a Block rule (replace broad "
        "overlapping CIDRs with Any / any, and never add a separate Allow rule as a workaround). "
        "Do NOT use sudo, PowerShell variables ($...), Write-Host, or Invoke-Expression. "
        "Copy any locked vendor patch command verbatim with exact single quotes and no extra flags." + keep,
        mitre_ctx + "Validation errors:\n- " + "\n- ".join(issues) + "\n\nScript:\n" + code,
    )
    return (strip_fences(text) + "\n") if text else None


def remediate(
    r: dict,
    script_id: str,
    progress=lambda msg: None,
    mitre: list[dict] | None = None,
) -> dict:
    """Generate -> validate -> send errors back to the agent -> retry, up to MAX_ATTEMPTS."""
    code = generate_script(r, mitre=mitre)
    locked = tuple(c["fix"] for c in r["cves"] if c.get("fix"))
    history = []
    checks = {"Syntax": False, "Parameter": False, "Safety": False}
    issues: list[str] = []
    for attempt in range(1, MAX_ATTEMPTS + 1):
        checks, issues = validate(code, locked)
        history.append({"attempt": attempt, "passed": all(checks.values()), "issues": issues})
        if all(checks.values()) or attempt == MAX_ATTEMPTS:
            break
        progress(f"{script_id}: attempt {attempt} failed validation, sending errors back to the agent")
        code = _llm_fix(code, issues, locked, mitre=mitre) or _rule_based_fix(code, locked)
    return {
        "script_id": script_id,
        "language": "PowerShell / Firewall CLI",
        "checks": checks,
        "issues": issues,
        "code": code,
        "attempts": len(history),
        "history": history,
    }