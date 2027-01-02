from __future__ import annotations

import json
import re

from backend import agent, auth, reference, risk

PATH_FIELDS = ("attack_path_id", "total_hops", "path_sequence")
STEP_FIELDS = ("step", "source_ip", "target_host", "exploited_cve")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def login(admin_id: str, password: str) -> dict:
    """Authenticate an administrator directly against Neo4j + bcrypt."""
    try:
        return auth.authenticate(admin_id, password)
    except ValueError as exc:
        return {"ok": False, "locked": False, "message": f"Configuration error: {exc}"}
    except Exception as exc:  # noqa: BLE001
        print(f"[login] Neo4j error: {exc}")
        return {
            "ok": False,
            "locked": False,
            "message": "Cannot connect to Neo4j. Check that Neo4j is running and your .env credentials are correct.",
        }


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

    # 3. Data types & consistency (duplicate IDs, total_hops, step numbering)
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
    seen_ids: set[str] = set()
    for i, p in enumerate(paths):
        if not isinstance(p, dict):
            errors.append(f"Invalid value at path {i + 1}: expected an object")
            continue

        raw_id = p.get("attack_path_id")
        name = raw_id if isinstance(raw_id, str) and raw_id.strip() else f"path {i + 1}"

        if "attack_path_id" in p:
            if not isinstance(raw_id, str) or not raw_id.strip():
                errors.append(f"Invalid value at path {i + 1}.attack_path_id: expected non-empty text")
            else:
                norm_id = raw_id.strip().upper()
                if norm_id in seen_ids:
                    errors.append(f"Duplicate attack_path_id '{raw_id.strip()}' at path {i + 1}")
                else:
                    seen_ids.add(norm_id)

        if "status" in p and not isinstance(p["status"], str):
            errors.append(f"Invalid value at {name}.status: expected text")

        hops = p.get("total_hops")
        hops_is_int = "total_hops" in p and not isinstance(hops, bool) and isinstance(hops, int)
        if "total_hops" in p and (not hops_is_int or hops < 1):
            errors.append(f"Invalid value at {name}.total_hops: expected a positive whole number")

        crit = p.get("target_criticality", p.get("criticality"))
        if crit is not None and (isinstance(crit, bool) or not isinstance(crit, (int, float, str))):
            errors.append(f"Invalid value at {name}.target_criticality: expected 1-100 or High/Medium/Low")

        if "privilege" in p and not isinstance(p["privilege"], str):
            errors.append(f"Invalid value at {name}.privilege: expected text")

        seq = p.get("path_sequence")
        if "path_sequence" in p and (not isinstance(seq, list) or not seq):
            errors.append(f"Invalid value at {name}.path_sequence: expected a non-empty list")
            continue

        if hops_is_int and hops >= 1 and isinstance(seq, list) and seq and hops != len(seq):
            errors.append(
                f"Invalid value at {name}.total_hops: expected {len(seq)} to match path_sequence length (got {hops})"
            )

        seen_steps: set[int] = set()
        for j, s in enumerate(seq or []):
            where = f"{name}.path_sequence[{j}]"
            if not isinstance(s, dict):
                errors.append(f"Invalid value at {where}: expected an object")
                continue
            if "step" in s:
                step_val = s["step"]
                if isinstance(step_val, bool) or not isinstance(step_val, int) or step_val < 1:
                    errors.append(f"Invalid value at {where}.step: expected a positive whole number")
                elif step_val in seen_steps:
                    errors.append(f"Duplicate step number {step_val} at {where}.step")
                else:
                    seen_steps.add(step_val)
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

    progress(
        "Agentic AI: explanation ("
        + ("Groq LLM" if agent.llm_enabled() else "template, no GROQ_API_KEY")
        + "), MITRE ATT&CK mapping and remediation scripts (PowerShell / Firewall CLI)"
    )
    results = []
    for r in ranked:
        pid = r["path"]["attack_path_id"]
        explanation, source = agent.explain(r)
        mitre = agent.map_mitre(r)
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
            "mitre": mitre,
            "script": agent.remediate(r, script_id, progress, mitre=mitre),
        })
    progress("Analysis complete")
    return results