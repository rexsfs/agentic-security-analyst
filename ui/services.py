from __future__ import annotations

import json

# Demo login for the frontend only. Remove when Neo4j login is done.
DEMO_ADMIN_ID = "admin"
DEMO_PASSWORD = "admin123"

REQUIRED_KEYS = ("hosts", "vulnerabilities", "attack_paths")


def login(admin_id: str, password: str) -> bool:
    """Return True if the administrator may sign in.

    TODO (backend): look up (:Administrator {admin_id}) in Neo4j and compare
    the password with bcrypt.checkpw(password, stored_hash).
    """
    return admin_id == DEMO_ADMIN_ID and password == DEMO_PASSWORD


def validate_json(raw: bytes) -> dict:
    """Check the uploaded file. Returns:
        {"format_ok": bool, "fields_ok": bool, "types_ok": bool, "errors": [str], "data": dict | None}

    TODO (backend): replace the simple checks below with your pydantic models
    (missing fields -> fields_ok False, wrong types -> types_ok False).
    """
    result = {"format_ok": False, "fields_ok": False, "types_ok": False, "errors": [], "data": None}
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result["errors"].append(f"Invalid JSON format: {exc}")
        return result
    result["format_ok"] = True

    missing = [k for k in REQUIRED_KEYS if not isinstance(data, dict) or k not in data]
    result["fields_ok"] = not missing
    result["errors"] += [f"Missing field: {k}" for k in missing]

    wrong = [k for k in REQUIRED_KEYS if isinstance(data, dict) and k in data and not isinstance(data[k], list)]
    result["types_ok"] = result["fields_ok"] and not wrong
    result["errors"] += [f"Invalid value at {k}: expected a list" for k in wrong]

    if result["format_ok"] and result["fields_ok"] and result["types_ok"]:
        result["data"] = data
    return result


def run_analysis(data: dict, progress=lambda msg: None) -> list[dict]:
    """Run risk scoring, LLM explanation, MITRE mapping and script generation.

    Must return a list sorted by score (highest first). Each item:
    {
        "path_id": "AP-001",
        "nodes": ["User", "Web Server", "Database"],
        "score": 92.5,
        "level": "High",                       # High / Medium / Low
        "explanation": "...",                  # from Groq
        "impact": "Data breach, service disruption",
        "mitre": [{"tactic_id": "TA0001", "tactic_name": "Initial Access", "technique_id": "T1190"}],
        "script": {
            "script_id": "RS-001",
            "language": "PowerShell",          # or "Firewall CLI"
            "checks": {"Syntax": True, "Parameter": True, "Safety": True},
            "issues": [],                      # reasons a check failed
            "code": "Stop-Service ...",
        },
    }

    TODO (backend): call your real pipeline here. Use progress("...") to show steps.
    """
    return []