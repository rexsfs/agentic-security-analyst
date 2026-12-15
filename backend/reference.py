from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path

REF_DIR = Path(__file__).resolve().parent.parent / "data" / "reference"
HOSTS_FILE = REF_DIR / "hosts.json"
VULNS_FILE = REF_DIR / "vulnerabilities.json"

DEFAULT_CVSS = 5.0          # neutral default when a CVE cannot be found (Section 4.5.2)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"


def _read(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def load_hosts() -> dict[str, str]:
    """hostname -> IP address"""
    return {h["hostname"]: h["ip"] for h in _read(HOSTS_FILE).get("hosts", []) if "hostname" in h and "ip" in h}


def load_vulns() -> dict[str, dict]:
    return {k.upper(): v for k, v in _read(VULNS_FILE).items() if not k.startswith("_")}


def _save_vuln(cve_id: str, info: dict) -> None:
    data = _read(VULNS_FILE)
    data[cve_id] = info
    try:
        VULNS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass


def _from_nvd(cve_id: str) -> dict | None:
    """Ask NVD for the CVSS base score and whether the CVE is in CISA KEV."""
    try:
        req = urllib.request.Request(NVD_URL.format(cve_id), headers={"User-Agent": "agentic-security-analyst"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            items = json.load(resp).get("vulnerabilities", [])
    except Exception:  # noqa: BLE001 - offline / rate limited -> fall back to default
        return None
    if not items:
        return None
    cve = items[0]["cve"]
    metrics = cve.get("metrics", {})
    score = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            score = metrics[key][0]["cvssData"]["baseScore"]
            break
    if score is None:
        return None
    return {"name": cve_id, "cvss": float(score), "kev": "cisaExploitAdd" in cve, "port": None}


def lookup_cve(cve_id: str, cache: dict[str, dict]) -> dict:
    """Return {name, cvss, kev, port, fix, privesc, found} for one CVE."""
    cve_id = cve_id.upper()
    if cve_id in cache:
        return {**cache[cve_id], "found": True}
    if os.getenv("USE_NVD", "false").lower() == "true":
        info = _from_nvd(cve_id)
        if info:
            cache[cve_id] = info
            _save_vuln(cve_id, info)
            return {**info, "found": True}
    return {"name": "Unknown vulnerability", "cvss": DEFAULT_CVSS, "kev": False, "port": None, "found": False}