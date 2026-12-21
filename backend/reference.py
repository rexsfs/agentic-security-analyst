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
_not_found: set[str] = set()   # CVEs NVD could not return in this run (do not ask again)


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
    """Save an NVD result to the local vulnerability reference data."""
    data = _read(VULNS_FILE)
    data[cve_id] = info
    try:
        VULNS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"[nvd] could not save {cve_id}: {exc}")


def nvd_enabled() -> bool:
    return os.getenv("USE_NVD", "true").lower() != "false"


def _from_nvd(cve_id: str) -> dict | None:
    """Ask NVD for the CVSS base score and whether the CVE is in the CISA KEV catalog."""
    headers = {"User-Agent": "agentic-security-analyst"}
    if os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.getenv("NVD_API_KEY")
    try:
        req = urllib.request.Request(NVD_URL.format(cve_id), headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            items = json.load(resp).get("vulnerabilities", [])
    except Exception as exc:  # noqa: BLE001 - offline / maintenance / rate limited -> default
        print(f"[nvd] lookup failed for {cve_id}: {exc}")
        return None
    if not items:
        print(f"[nvd] {cve_id} not found in NVD")
        return None

    cve = items[0]["cve"]
    metrics = cve.get("metrics", {})
    score = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
            score = primary["cvssData"]["baseScore"]
            break
    if score is None:
        print(f"[nvd] {cve_id} has no CVSS score yet")
        return None
    return {"name": cve.get("cisaVulnerabilityName", cve_id), "cvss": float(score),
            "kev": "cisaExploitAdd" in cve, "port": None, "source": "NVD"}


def lookup_cve(cve_id: str, cache: dict[str, dict]) -> dict:
    """Local reference data first, then NVD (saved locally), then the default CVSS 5.0."""
    cve_id = cve_id.upper()
    if cve_id in cache:
        return {**cache[cve_id], "found": True}
    if nvd_enabled() and cve_id not in _not_found:
        info = _from_nvd(cve_id)
        if info:
            cache[cve_id] = info
            _save_vuln(cve_id, info)
            print(f"[nvd] {cve_id}: CVSS {info['cvss']}, KEV {info['kev']} (saved locally)")
            return {**info, "found": True}
        _not_found.add(cve_id)
    return {"name": "Unknown vulnerability", "cvss": DEFAULT_CVSS, "kev": False, "port": None, "found": False}