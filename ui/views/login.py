"""Figure 4.12 - Login."""
import time

import streamlit as st

from ui import services
from ui.components import ICON, md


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

        clean_id = admin_id.strip()
        if not clean_id or not password:
            st.error("Please enter your Administrator ID and password.")
            return

        res = services.login(clean_id, password)
        if res["ok"]:
            st.session_state.authenticated = True
            st.session_state.admin_id = clean_id
            st.session_state.logout_reason = None
            st.session_state.last_active = time.time()
            st.session_state.page = "dashboard"
            st.rerun()

        st.error(res["message"])