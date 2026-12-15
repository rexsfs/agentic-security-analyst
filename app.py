"""Agentic Security Analyst - Streamlit Administrator Dashboard.

Run:  streamlit run app.py
"""
import time

import streamlit as st
from dotenv import load_dotenv

load_dotenv()   # reads GROQ_API_KEY, NEO4J_URI, ... from .env

st.set_page_config(page_title="Agentic Security Analyst", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

from ui import state  # noqa: E402
from ui.components import sidebar  # noqa: E402
from ui.styles import inject_css  # noqa: E402
from ui.views import attack_paths, dashboard, login, remediation  # noqa: E402

SESSION_TIMEOUT = 15 * 60   # seconds of inactivity before logout (NFR05)

PAGES = {
    "dashboard": dashboard.render,
    "attack_paths": attack_paths.render,
    "remediation": remediation.render,
}


def main() -> None:
    state.init()
    if not st.session_state.authenticated:
        inject_css(login=True)
        login.render()
        return
    if time.time() - st.session_state.last_active > SESSION_TIMEOUT:
        state.logout("Your session expired after 15 minutes of inactivity. Please sign in again.")
    st.session_state.last_active = time.time()

    inject_css()
    sidebar()
    PAGES.get(st.session_state.page, dashboard.render)()


main()