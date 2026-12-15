"""Figure 4.12 - Login."""
import time

import streamlit as st

from ui import services
from ui.components import ICON, md

MAX_ATTEMPTS = 5
LOCK_SECONDS = 15 * 60   # 15-minute lockout after 5 failed attempts (NFR05)


def render() -> None:
    with st.container(key="login_card"):
        md(f'<div class="login-brand">{ICON["shield"]}<div class="login-title">Agentic Security Analyst</div></div>')

        if st.session_state.logout_reason:
            st.info(st.session_state.logout_reason)

        with st.form("login_form", border=False):
            admin_id = st.text_input("Administrator ID", autocomplete="username")
            password = st.text_input("Password", type="password", autocomplete="current-password")
            submitted = st.form_submit_button("Sign In", width="stretch")

        if not submitted:
            return

        remaining = st.session_state.lock_until - time.time()
        if remaining > 0:
            st.error(f"Account locked after {MAX_ATTEMPTS} failed attempts. "
                     f"Try again in {int(remaining) // 60 + 1} minute(s).")
            return
        if not admin_id or not password:
            st.error("Please enter your Administrator ID and password.")
            return

        if services.login(admin_id.strip(), password):
            st.session_state.authenticated = True
            st.session_state.admin_id = admin_id.strip()
            st.session_state.failed_logins = 0
            st.session_state.logout_reason = None
            st.session_state.last_active = time.time()
            st.session_state.page = "dashboard"
            st.rerun()

        st.session_state.failed_logins += 1
        if st.session_state.failed_logins >= MAX_ATTEMPTS:
            st.session_state.lock_until = time.time() + LOCK_SECONDS
            st.session_state.failed_logins = 0
        st.error("Invalid Administrator ID or password.")