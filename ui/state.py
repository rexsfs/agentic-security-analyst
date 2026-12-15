from __future__ import annotations

import streamlit as st

NAV = [
    ("dashboard", "Dashboard", ":material/home:"),
    ("attack_paths", "Attack Path Analysis", ":material/hub:"),
    ("remediation", "Remediation Scripts", ":material/code:"),
]

DEFAULTS = {
    "authenticated": False,
    "admin_id": None,
    "failed_logins": 0,
    "lock_until": 0.0,
    "page": "dashboard",
    "validation": None,        # dict from services.validate_json
    "dataset_name": None,
    "analysis": None,          # list[dict] from services.run_analysis
    "last_analysis": None,     # datetime
    "selected_path": None,     # path_id
    "selected_script": None,   # script_id
    "last_active": 0.0,        # for the 15-minute inactivity timeout (NFR05)
    "logout_reason": None,
}


def init() -> None:
    for key, value in DEFAULTS.items():
        st.session_state.setdefault(key, value)


def go(page: str) -> None:
    st.session_state.page = page
    st.rerun()


def logout(reason: str | None = None) -> None:
    lock_until = st.session_state.get("lock_until", 0.0)
    for key in list(st.session_state.keys()):
        del st.session_state[key]
    st.session_state.logout_reason = reason
    st.session_state.lock_until = lock_until     # logging out must not clear a lockout
    st.rerun()