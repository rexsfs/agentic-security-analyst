"""FR09 & NFR04 - MITRE ATT&CK mapping verified strictly against data/reference/mitre.json."""
from __future__ import annotations

import json
import re
from pathlib import Path

from backend.llm import ask_llm, llm_enabled, strip_fences

MITRE_FILE = Path(__file__).resolve().parent.parent / "data" / "reference" / "mitre.json"
HIGH_PRIVILEGES = {"administrator", "domain_admin"}


def _load_mitre_data() -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    """Load techniques and fallback rules strictly from data/reference/mitre.json."""
    try:
        raw = json.loads(MITRE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[mitre] Could not load {MITRE_FILE}: {exc}")
        return {}, {}
    if not isinstance(raw, dict):
        return {}, {}

    catalog: dict[str, dict[str, str]] = {}
    for tech_id, tactics in (raw.get("techniques") or {}).items():
        if not isinstance(tech_id, str) or not isinstance(tactics, dict):
            continue
        clean = {
            k.strip().upper(): str(v).strip()
            for k, v in tactics.items()
            if isinstance(k, str) and re.match(r"^TA\d{4}$", k.strip(), re.IGNORECASE) and v
        }
        if clean:
            catalog[tech_id.strip().upper()] = clean

    rules = raw.get("fallback_rules") if isinstance(raw.get("fallback_rules"), dict) else {}
    return catalog, rules


def _resolve(rule_key: str, catalog: dict, rules: dict) -> dict | None:
    entry = rules.get(rule_key)
    if not isinstance(entry, dict):
        return None
    tech_id = str(entry.get("technique_id", "")).strip().upper()
    tactic_id = str(entry.get("tactic_id", "")).strip().upper()
    if tech_id in catalog and tactic_id in catalog[tech_id]:
        return {
            "tactic_id": tactic_id,
            "tactic_name": catalog[tech_id][tactic_id],
            "technique_id": tech_id,
        }
    return None


def _rule_based_mitre(r: dict, catalog: dict, rules: dict) -> list[dict]:
    out, seen = [], set()
    for step, cve in zip(r["steps"], r["cves"]):
        source_is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", step["source_ip"]))
        if cve.get("privesc"):
            key = "privesc"
        elif not source_is_ip:
            key = "initial_access"
        else:
            key = "lateral_movement"
        item = _resolve(key, catalog, rules)
        if item and item["technique_id"] not in seen:
            seen.add(item["technique_id"])
            out.append(item)

    priv_key = (r.get("privilege") or "").strip().lower()
    if priv_key in HIGH_PRIVILEGES:
        item = _resolve("high_privilege", catalog, rules)
        if item and item["technique_id"] not in seen:
            out.append(item)
    return out


def map_mitre(r: dict) -> list[dict]:
    """Map attack steps via Groq LLM verified against mitre.json, with rule fallback from mitre.json."""
    catalog, rules = _load_mitre_data()
    if not catalog:
        return []

    if llm_enabled():
        allowed_lines = [
            f"{tid}: " + ", ".join(f"{ta_id} ({ta_name})" for ta_id, ta_name in tactics.items())
            for tid, tactics in catalog.items()
        ]
        step_lines = [
            f"Step {step['step']}: {step['source_ip']} -> {step['target_host']} via {cve['id']} ({cve.get('name') or cve['id']})"
            for step, cve in zip(r["steps"], r["cves"])
        ]
        priv_text = r.get("privilege") or "Not specified by discovery engine"
        prompt = (
            "Map this attack path to MITRE ATT&CK techniques. Reply with ONLY a JSON array of objects using keys "
            "tactic_id, tactic_name, technique_id. Choose ONLY IDs from the allowed catalog below.\n\n"
            "Allowed catalog:\n" + "\n".join(allowed_lines) + "\n\n"
            "Attack steps:\n" + "\n".join(step_lines) + "\n"
            f"Privilege gained: {priv_text}"
        )
        raw = ask_llm("Return strictly valid JSON only, no markdown or commentary.", prompt)
        if raw:
            try:
                parsed = json.loads(strip_fences(raw))
                if isinstance(parsed, list):
                    verified, seen = [], set()
                    for item in parsed:
                        if not isinstance(item, dict):
                            continue
                        tech_id = str(item.get("technique_id", "")).strip().upper()
                        tactic_id = str(item.get("tactic_id", "")).strip().upper()
                        if tech_id in catalog and tactic_id in catalog[tech_id] and tech_id not in seen:
                            seen.add(tech_id)
                            verified.append({
                                "tactic_id": tactic_id,
                                "tactic_name": catalog[tech_id][tactic_id],
                                "technique_id": tech_id,
                            })
                    if verified:
                        return verified
            except json.JSONDecodeError:
                pass

    return _rule_based_mitre(r, catalog, rules)