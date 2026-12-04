import streamlit as st

from ui import state
from ui.components import ICON, badge, esc, md, page_header, stat_card

ARROW = " → "


def empty_state() -> None:
    with st.container(key="card_empty"):
        md('<div class="empty"><p class="card-title">No analysis yet</p>'
           '<p>Upload an attack path JSON file on the Dashboard and start the security analysis.</p></div>')
        _, mid, _ = st.columns([2, 1, 2])
        if mid.button("Go to Dashboard", type="primary", width="stretch"):
            state.go("dashboard")


def _table(results: list[dict], selected: str) -> None:
    widths = [1.1, 2.2, 0.9, 1.1, 1.1]
    with st.container(key="card_paths"):
        md('<p class="card-title" style="margin-bottom:1rem">Prioritised Attack Paths</p>')
        with st.container(key="table_head"):
            for col, label in zip(st.columns(widths), ["ID", "Attack Path", "Risk Score", "Level", "Action"]):
                col.markdown(f'<div class="th">{label}</div>', unsafe_allow_html=True)
        for r in results:
            pid = r["path_id"]
            with st.container(key=f"row_{'sel' if pid == selected else 'n'}_{pid}"):
                c = st.columns(widths, vertical_alignment="center")
                c[0].markdown(f'<div class="td id" style="white-space:nowrap">{esc(pid)}</div>', unsafe_allow_html=True)
                c[1].markdown(f'<div class="td">{esc(ARROW.join(r["nodes"]))}</div>', unsafe_allow_html=True)
                c[2].markdown(f'<div class="td score">{r["score"]}</div>', unsafe_allow_html=True)
                c[3].markdown(badge(r["level"]), unsafe_allow_html=True)
                if c[4].button("View", key=f"view_{pid}", width="stretch"):
                    st.session_state.selected_path = pid
                    st.rerun()


def _details(r: dict) -> None:
    with st.container(key="card_details"):
        h1, h2 = st.columns([3, 2], vertical_alignment="center")
        h1.markdown('<p class="card-title">Path Details</p>', unsafe_allow_html=True)
        h2.markdown(f'<div style="text-align:right"><span class="badge {r["level"]} outline">{r["level"]} Risk</span></div>',
                    unsafe_allow_html=True)

        chips = "".join(
            f'<div class="chip"><div class="tid">{esc(m["tactic_id"])}</div>'
            f'<div class="tn">{esc(m["tactic_name"])}</div><div class="tq">{esc(m["technique_id"])}</div></div>'
            for m in r["mitre"])
        md(f"""
        <div class="kv"><b>Attack Path ID:</b><span>{esc(r["path_id"])}</span>
        <b>Path:</b><span>{esc(ARROW.join(r["nodes"]))}</span>
        <b>Risk Score:</b><span>{r["score"]} / 100</span></div>
        <hr style="margin:.6rem 0 0;border-color:var(--border)">
        <div class="sec">{ICON["info"]}Risk Explanation (LLM Analysis)</div>
        <p style="font-size:1.02rem;line-height:1.5;margin:0">{esc(r["explanation"])}</p>
        <div class="sec">{ICON["impact"]}Potential Impact</div>
        <p style="font-size:1.02rem;margin:0">{esc(r["impact"])}</p>
        <div class="sec">MITRE ATT&amp;CK Mapping</div>
        <div class="mitre">{chips}</div>
        """)
        st.write("")
        _, mid, _ = st.columns([0.4, 3, 0.4])
        with mid, st.container(key="inspect_btn"):
            if st.button("Inspect Remediation Script", icon=":material/arrow_forward:", width="stretch"):
                st.session_state.selected_script = r["script"]["script_id"]
                state.go("remediation")


def render() -> None:
    page_header("Attack Path Analysis", "Review ranked attack paths, risk explanations and MITRE ATT&CK mapping")
    results: list[dict] | None = st.session_state.analysis
    if not results:
        empty_state()
        return

    counts = {lvl: sum(r["level"] == lvl for r in results) for lvl in ("High", "Medium", "Low")}
    _, a, b, c, _ = st.columns([0.25, 1, 1, 1, 0.25], gap="large")
    with a:
        stat_card("high", "warn", str(counts["High"]), "High")
    with b:
        stat_card("medium", "warn", str(counts["Medium"]), "Medium")
    with c:
        stat_card("low", "network", str(counts["Low"]), "Low")
    st.write("")

    ids = [r["path_id"] for r in results]
    selected = st.session_state.selected_path if st.session_state.selected_path in ids else ids[0]
    left, right = st.columns([1.15, 1], gap="medium")
    with left:
        _table(results, selected)
    with right:
        _details(next(r for r in results if r["path_id"] == selected))