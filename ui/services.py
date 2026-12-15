"""The ONLY place the frontend talks to the backend (backend/ package).

login()          -> backend.auth      (Neo4j + bcrypt, or demo account)
validate_json()  -> checks below      (format, required fields, data types)
run_analysis()   -> backend.risk + backend.agent
"""
from __future__ import annotations

import json
import re

from backend import agent, auth, reference, risk

PATH_FIELDS = ("attack_path_id", "path_sequence")
STEP_FIELDS = ("step", "source_ip", "target_host", "exploited_cve")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def login(admin_id: str, password: str) -> bool:
    """Return True if the administrator may sign in (bcrypt check, Neo4j if configured)."""
    try:
        return auth.verify_login(admin_id, password)
    except Exception as exc:  # noqa: BLE001 - e.g. Neo4j not running
        print(f"[login] {exc}")
        return False


def validate_json(raw: bytes) -> dict:
    """Check the uploaded file from the Attack Path Discovery Engine. Returns:
        {"format_ok": bool, "fields_ok": bool, "types_ok": bool, "errors": [str], "data": dict | None}

    The file may hold ONE path {...}, a LIST of paths [{...}, {...}],
    or {"attack_paths": [{...}, ...]}. data is always {"attack_paths": [...]}.
    """
    result = {"format_ok": False, "fields_ok": False, "types_ok": False, "errors": [], "data": None}

    # 1. JSON format
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result["errors"].append(f"Invalid JSON format: {exc}")
        return result
    paths = _as_path_list(data)
    if paths is None:
        result["errors"].append("Invalid JSON format: expected one attack path object or a list of them")
        return result
    result["format_ok"] = True

    # 2. Required fields
    missing = []
    for i, p in enumerate(paths):
        if not isinstance(p, dict):
            continue
        name = p.get("attack_path_id", f"path {i + 1}")
        missing += [f"{name}.{f}" for f in PATH_FIELDS if f not in p]
        if isinstance(p.get("path_sequence"), list):
            for j, s in enumerate(p["path_sequence"]):
                if isinstance(s, dict):
                    missing += [f"{name}.path_sequence[{j}].{f}" for f in STEP_FIELDS if f not in s]
    result["fields_ok"] = not missing
    result["errors"] += [f"Missing field: {m}" for m in missing]

    # 3. Data types
    wrong = _wrong_types(paths)
    result["types_ok"] = result["fields_ok"] and not wrong
    result["errors"] += wrong

    if result["format_ok"] and result["fields_ok"] and result["types_ok"]:
        result["data"] = {"attack_paths": paths}
    return result


def _as_path_list(data):
    if isinstance(data, list):
        return data or None
    if isinstance(data, dict):
        if isinstance(data.get("attack_paths"), list):
            return data["attack_paths"] or None
        return [data]
    return None


def _wrong_types(paths: list) -> list[str]:
    errors = []
    for i, p in enumerate(paths):
        if not isinstance(p, dict):
            errors.append(f"Invalid value at path {i + 1}: expected an object")
            continue
        name = p.get("attack_path_id", f"path {i + 1}")
        if "attack_path_id" in p and not isinstance(p["attack_path_id"], str):
            errors.append(f"Invalid value at {name}.attack_path_id: expected text")
        if "total_hops" in p and (isinstance(p["total_hops"], bool) or not isinstance(p["total_hops"], int)):
            errors.append(f"Invalid value at {name}.total_hops: expected a whole number")
        crit = p.get("target_criticality", p.get("criticality"))
        if crit is not None and (isinstance(crit, bool) or not isinstance(crit, (int, float, str))):
            errors.append(f"Invalid value at {name}.target_criticality: expected 1-100 or High/Medium/Low")
        if "privilege" in p and not isinstance(p["privilege"], str):
            errors.append(f"Invalid value at {name}.privilege: expected text")
        seq = p.get("path_sequence")
        if "path_sequence" in p and (not isinstance(seq, list) or not seq):
            errors.append(f"Invalid value at {name}.path_sequence: expected a non-empty list")
            continue
        for j, s in enumerate(seq or []):
            where = f"{name}.path_sequence[{j}]"
            if not isinstance(s, dict):
                errors.append(f"Invalid value at {where}: expected an object")
                continue
            if "step" in s and (isinstance(s["step"], bool) or not isinstance(s["step"], int)):
                errors.append(f"Invalid value at {where}.step: expected a whole number")
            for f in ("source_ip", "target_host"):
                if f in s and (not isinstance(s[f], str) or not s[f].strip()):
                    errors.append(f"Invalid value at {where}.{f}: expected text")
            cve = s.get("exploited_cve")
            if "exploited_cve" in s and (not isinstance(cve, str) or not CVE_PATTERN.match(cve)):
                errors.append(f"Invalid value at {where}.exploited_cve: expected a CVE id like CVE-2019-0708")
    return errors


def run_analysis(data: dict, progress=lambda msg: None) -> list[dict]:
    """Contextual risk ranking, then the Agentic AI Module for each ranked path."""
    progress("Loading host and vulnerability reference data")
    hosts, vulns = reference.load_hosts(), reference.load_vulns()

    progress("Calculating contextual risk scores and ranking attack paths")
    ranked = risk.rank_paths(data["attack_paths"], hosts, vulns)

    progress("Agentic AI: explanation (" + ("Groq LLM" if agent.llm_enabled() else "template, no GROQ_API_KEY")
             + "), MITRE ATT&CK mapping and remediation scripts")
    results = []
    for r in ranked:
        pid = r["path"]["attack_path_id"]
        explanation, source = agent.explain(r)
        script_id = pid.replace("AP", "RS", 1) if pid.upper().startswith("AP") else f"RS-{pid}"
        results.append({
            "path_id": pid,
            "priority": r["priority"],
            "nodes": [r["steps"][0]["source_ip"]] + [s["target_host"] for s in r["steps"]],
            "score": r["score"],
            "level": r["level"],
            "breakdown": r["breakdown"],
            "asset": r["asset"],
            "target": r["target"],
            "explanation": explanation,
            "explanation_source": source,
            "impact": agent.impact(r),
            "mitre": agent.map_mitre(r),
            "script": agent.remediate(r, script_id, progress),
        })
    progress("Analysis complete")
    return results