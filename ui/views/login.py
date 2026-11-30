import time

import streamlit as st

from ui import services
from ui.components import ICON, md

MAX_ATTEMPTS = 5
LOCK_SECONDS = 60


def render() -> None:
    _, mid, _ = st.columns([1, 1.25, 1])
    with mid, st.container(key="login_card"):
        md(f'<div class="login-brand">{ICON["shield"]}<h1>Agentic Security Analyst</h1></div>'
           '<p class="login-sub">Sign in to access your security risk portal</p>')

        with st.form("login_form", border=False):
            admin_id = st.text_input("Administrator ID", autocomplete="username")
            password = st.text_input("Password", type="password", autocomplete="current-password")
            submitted = st.form_submit_button("Sign In", width="stretch")

        if not submitted:
            return

        remaining = st.session_state.lock_until - time.time()
        if remaining > 0:
            st.error(f"Too many failed attempts. Try again in {int(remaining) + 1} seconds.")
            return
        if not admin_id or not password:
            st.error("Please enter your Administrator ID and password.")
            return

        if services.login(admin_id.strip(), password):
            st.session_state.authenticated = True
            st.session_state.admin_id = admin_id.strip()
            st.session_state.failed_logins = 0
            st.session_state.page = "dashboard"
            st.rerun()

        st.session_state.failed_logins += 1
        if st.session_state.failed_logins >= MAX_ATTEMPTS:
            st.session_state.lock_until = time.time() + LOCK_SECONDS
            st.session_state.failed_logins = 0
        st.error("Invalid Administrator ID or password.")
