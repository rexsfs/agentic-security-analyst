from datetime import datetime
from pathlib import Path

import streamlit as st

from ui import services, state
from ui.components import ICON, badge, esc, md, page_header, stat_card

SAMPLE = Path(__file__).resolve().parents[2] / "data" / "sample_attack_paths.json"


def _time_ago(ts: datetime | None) -> str:
    if ts is None:
        return "Never"
    secs = int((datetime.now() - ts).total_seconds())
    if secs < 60:
        return "Just now"
    if secs < 3600:
        return f"{secs // 60} min ago"
    if secs < 86400:
        return f"{secs // 3600} h ago"
    return ts.strftime("%d %b %Y")


def _is_valid(v: dict | None) -> bool:
    return bool(v and v["format_ok"] and v["fields_ok"] and v["types_ok"])


def _load(raw: bytes, name: str) -> None:
    st.session_state.validation = services.validate_json(raw)
    st.session_state.dataset_name = name


def _validation_card() -> None:
    v = st.session_state.validation
    if v is None:
        cls, head = "idle", badge("Pending")
        items = [("idle", "JSON format correct"), ("idle", "Required fields found"), ("idle", "Data types validated")]
    else:
        cls = "ok" if _is_valid(v) else "bad"
        head = badge("Valid") if _is_valid(v) else badge("Failed")
        items = [("ok" if v["format_ok"] else "bad", "JSON format correct"),
                 ("ok" if v["fields_ok"] else "bad", "Required fields found"),
                 ("ok" if v["types_ok"] else "bad", "Data types validated")]
    icon_for = {"ok": ICON["check"], "bad": ICON["cross"], "idle": ICON["dot"]}
    name = f' <span class="muted" style="font-weight:400">· {esc(st.session_state.dataset_name)}</span>' \
        if st.session_state.dataset_name else ""
    rows = "".join(f'<div class="valid-item {c}">{icon_for[c]}{t}</div>' for c, t in items)
    errors = ""
    if v is not None and v["errors"]:
        errors = ('<div class="issues" style="margin-top:.8rem"><b>Validation errors</b><ul>'
                  + "".join(f"<li>{esc(e)}</li>" for e in v["errors"][:8]) + "</ul></div>")
    md(f'<div class="valid-card {cls}"><div class="valid-head"><span class="valid-item {cls}" style="margin:0">'
       f'{icon_for[cls]}JSON Validation{name}</span>{head}</div>{rows}{errors}</div>')


def render() -> None:
    page_header("Administrator Dashboard", "Upload and analyse attack path data")

    # ---- upload
    with st.container(key="card_upload"):
        md('<p class="card-title sm">Upload Attack Path JSON</p>'
           '<p class="muted" style="margin:0 0 .6rem">Select a JSON dataset from the Attack Path Discovery Engine</p>')
        c1, c2, c3 = st.columns([5, 1, 4], vertical_alignment="center")
        with c1:
            up = st.file_uploader("Drag and drop JSON file here", type=["json"], label_visibility="collapsed")
            if up is not None and st.session_state.get("_last_upload") != (up.name, up.size):
                st.session_state["_last_upload"] = (up.name, up.size)
                _load(up.getvalue(), up.name)
        with c2:
            md('<div class="or">or</div>')
        with c3:
            if st.button("Use Sample Dataset", icon=":material/folder_open:", type="primary", width="stretch"):
                st.session_state["_last_upload"] = None
                _load(SAMPLE.read_bytes(), SAMPLE.name)
            md('<p class="muted" style="text-align:center;font-size:.85rem;margin-top:.4rem">'
               'Mock dataset for development and demo</p>')

    st.write("")
    _validation_card()
    st.write("")

    v = st.session_state.validation
    if st.button("Start Security Analysis", icon=":material/play_arrow:", type="primary", width="stretch",
                 disabled=not _is_valid(v)):
        with st.status("Running security analysis...", expanded=True) as status:
            results = services.run_analysis(v["data"], progress=status.write)
            status.update(label="Analysis complete", state="complete")
        st.session_state.analysis = results
        st.session_state.last_analysis = datetime.now()
        st.session_state.selected_path = results[0]["path_id"]
        st.session_state.selected_script = results[0]["script"]["script_id"]
        state.go("attack_paths")

    # ---- summary
    st.write("")
    md('<p class="card-title sm" style="margin-bottom:.6rem">System Summary</p>')
    results = st.session_state.analysis or []
    high = sum(r["level"] == "High" for r in results)
    passed = sum(all(r["script"]["checks"].values()) for r in results)
    a, b = st.columns(2)
    with a:
        stat_card("high", "warn", str(high), "High Risks", "red")
    with b:
        stat_card("green", "shieldcheck", str(len(results)), f"Total Scripts ({passed} passed)", "green")
    st.write("")
    a, b = st.columns(2)
    with a:
        stat_card("low", "network", str(len(results)), "Total Attack Paths", "blue")
    with b:
        stat_card("violet", "clock", _time_ago(st.session_state.last_analysis), "Last Analysis", "violet")
