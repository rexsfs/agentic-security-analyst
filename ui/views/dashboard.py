from datetime import datetime

import streamlit as st

from ui import services, state
from ui.components import is_valid, md, page_header, stat_card, time_ago, validation_card


def _load(raw: bytes, name: str) -> None:
    st.session_state.validation = services.validate_json(raw)
    st.session_state.dataset_name = name


def _upload_card() -> None:
    with st.container(key="card_upload"):
        md('<p class="card-title sm">Upload Attack Path JSON</p>'
           '<p class="card-sub">Select a JSON File</p>')

        # The uploaders get a new key after each upload so they reset to their empty look.
        ver = st.session_state.get("_upload_ver", 0)
        left, mid, right = st.columns([5, 1, 4], vertical_alignment="center")
        with left, st.container(key="up_drop"):
            dropped = st.file_uploader("Drag and drop JSON file here", type=["json"],
                                       label_visibility="collapsed", key=f"file_drop_{ver}")
        with mid:
            md('<div class="or inline">or</div>')
        with right, st.container(key="up_browse"):
            browsed = st.file_uploader("Browse JSON File", type=["json"],
                                       label_visibility="collapsed", key=f"file_browse_{ver}")

        if st.session_state.dataset_name:
            _show_file_in_dropzone(st.session_state.dataset_name)

        up = dropped or browsed
        if up is not None:
            _load(up.getvalue(), up.name)
            st.session_state["_upload_ver"] = ver + 1
            st.rerun()


def _show_file_in_dropzone(name: str) -> None:
    """After an upload, show the file name inside the drag-and-drop box."""
    safe = "".join(ch for ch in name if ch not in '<>"\\\n')
    md(f"""<style>
    .st-key-up_drop [data-testid="stFileUploaderDropzone"]{{border-color:#86d9a8; background:#f2fbf6}}
    .st-key-up_drop [data-testid="stFileUploaderDropzone"]::after{{content:"{safe}"; color:#15803d}}
    .st-key-up_drop [data-testid="stFileUploaderDropzoneInstructions"] span::after{{content:"Drop another file to replace"}}
    </style>""")


def _start_button() -> None:
    v = st.session_state.validation
    if not st.button("Start Security Analysis", icon=":material/play_arrow:", type="primary",
                     width="stretch", disabled=not is_valid(v)):
        return

    with st.status("Running security analysis...", expanded=True) as status:
        results = services.run_analysis(v["data"], progress=status.write)
        status.update(label="Analysis complete", state="complete")
    st.session_state.analysis = results
    st.session_state.last_analysis = datetime.now()

    if results:
        st.session_state.selected_path = results[0]["path_id"]
        st.session_state.selected_script = results[0]["script"]["script_id"]
        state.go("attack_paths")
    st.warning("The analysis found no attack paths in this file. Check the attack_paths list in your JSON.")


def _summary() -> None:
    md('<p class="section-title">System Summary</p>')
    results = st.session_state.analysis or []
    high = sum(r["level"] == "High" for r in results)

    a, b = st.columns(2)
    with a:
        stat_card("high", "warn", str(high), "High Risks", "red")
    with b:
        stat_card("green", "shieldcheck", str(len(results)), "Total Scripts", "green")
    st.write("")
    a, b = st.columns(2)
    with a:
        stat_card("low", "network", str(len(results)), "Total Attack Paths", "blue")
    with b:
        stat_card("violet", "clock", time_ago(st.session_state.last_analysis), "Last Analysis", "violet")


def render() -> None:
    page_header("Administrator Dashboard", "Upload and analyse attack path data")
    _upload_card()
    st.write("")
    validation_card(st.session_state.validation, st.session_state.dataset_name)
    st.write("")
    _start_button()
    st.write("")
    _summary()