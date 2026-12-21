"""FR10 & FR11 - PowerShell / Firewall CLI script generation and 3-attempt correction loop."""
from __future__ import annotations

import re

from backend.llm import ask_llm, llm_enabled, strip_fences
from backend.validator import commands, mgmt_subnet, norm, validate

MAX_ATTEMPTS = 3


def _cve_label(cve: dict) -> str:
    return cve.get("name") or cve["id"]


def _generate_template_script(r: dict) -> str:
    lines = [
        f"# Remediation draft for {r['path']['attack_path_id']} -> {r['target']} (DO NOT auto-execute)",
        "# Review manually. Where both Option A and Option B appear, run the one matching your OS/CLI.",
        "",
    ]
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


def _llm_generate_script(r: dict, locked: tuple[str, ...]) -> str | None:
    step_lines = [
        f"Step {step['step']}: {step['source_ip']} -> {step['target_host']} via {cve['id']} "
        f"({_cve_label(cve)}, port={cve.get('port') or 'unknown'}, has_fix={bool(cve.get('fix'))})"
        for step, cve in zip(r["steps"], r["cves"])
    ]
    keep = ("\nKeep these exact vendor patch commands unchanged:\n" + "\n".join(locked)) if locked else ""
    prompt = (
        "Draft a concise, safe remediation script using approved PowerShell Verb-Noun cmdlets "
        "(e.g. New-NetFirewallRule, Set-ItemProperty, Stop-Service, Get-HotFix) and/or Firewall CLI "
        "(`netsh advfirewall firewall add rule ...`, `iptables`, or `ufw`).\n"
        f"Never block the management subnet {mgmt_subnet()}. Include '#' comments marking target host and step. "
        "Reply with ONLY the script, no markdown fences, no prose." + keep + "\n\n"
        "Attack path steps:\n" + "\n".join(step_lines)
    )
    text = ask_llm("You are a defensive security engineer drafting safe remediation scripts.", prompt)
    return (strip_fences(text) + "\n") if text else None


def generate_script(r: dict) -> str:
    """Use template when local fix/port metadata exists; invoke Groq LLM for NVD-only CVEs."""
    locked = tuple(c["fix"] for c in r["cves"] if c.get("fix"))
    needs_llm = any(not c.get("fix") and not c.get("port") for c in r["cves"])
    if needs_llm and llm_enabled():
        generated = _llm_generate_script(r, locked)
        if generated:
            return generated
    return _generate_template_script(r)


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


def _llm_fix(code: str, issues: list[str], locked: tuple[str, ...] = ()) -> str | None:
    keep = (
        "\nThese vendor patch commands must stay exactly as they are (do not remove or rewrite them):\n"
        + "\n".join(locked)
        if locked else ""
    )
    text = ask_llm(
        "You correct PowerShell and Firewall CLI remediation scripts. Reply with ONLY the corrected script, "
        "no markdown fences, no explanations. Keep '#' comments. Use only approved PowerShell Verb-Noun cmdlets "
        "(New-NetFirewallRule, Set-ItemProperty, Set-SmbServerConfiguration, Stop-Service, Disable-*, Get-HotFix) "
        "or Firewall CLI commands (netsh advfirewall firewall, iptables, ufw). Never block "
        f"{mgmt_subnet()} and never use destructive or Invoke-Expression commands." + keep,
        "Validation errors:\n- " + "\n- ".join(issues) + "\n\nScript:\n" + code,
    )
    return (strip_fences(text) + "\n") if text else None


def remediate(r: dict, script_id: str, progress=lambda msg: None) -> dict:
    """Generate -> validate -> send errors back to the agent -> retry, up to MAX_ATTEMPTS."""
    code = generate_script(r)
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
        code = _llm_fix(code, issues, locked) or _rule_based_fix(code, locked)
    return {
        "script_id": script_id,
        "language": "PowerShell / Firewall CLI",
        "checks": checks,
        "issues": issues,
        "code": code,
        "attempts": len(history),
        "history": history,
    }