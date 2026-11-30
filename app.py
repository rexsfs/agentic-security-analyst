import streamlit as st

st.set_page_config(page_title="Agentic Security Analyst", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

from ui import state  # noqa: E402
from ui.components import sidebar  # noqa: E402
from ui.styles import inject_css  # noqa: E402
from ui.views import attack_paths, dashboard, login, remediation  # noqa: E402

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
    inject_css()
    sidebar()
    PAGES.get(st.session_state.page, dashboard.render)()


main()