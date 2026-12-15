import streamlit as st
import streamlit.components.v1 as components

from ui.components import ICON, badge, esc, md, page_header
from ui.views.attack_paths import ARROW, empty_state


def _code_card(r: dict) -> None:
    """Dark code panel with its own Copy button (rendered as one HTML component)."""
    s = r["script"]
    lines = []
    for line in s["code"].rstrip("\n").splitlines():
        color = "#7fc97f" if line.lstrip().startswith("#") else "#e9e48a"
        lines.append(f'<span style="color:{color}">{esc(line) or "&nbsp;"}</span>')
    body = "\n".join(lines)
    height = min(560, max(300, 70 + 21 * len(lines)))
    components.html(f"""
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@500&family=JetBrains+Mono&display=swap" rel="stylesheet">
<style>
 body{{margin:0}} .card{{background:#0b1220;border-radius:6px;overflow:hidden;border:1px solid #1e293b;height:{height}px;box-sizing:border-box;display:flex;flex-direction:column}}
 .hd{{background:#1e293b;display:flex;justify-content:space-between;align-items:center;padding:8px 10px 8px 14px;
      font:500 15px Inter,sans-serif;color:#f1f5f9}}
 .hd span{{display:flex;align-items:center;gap:10px}}
 button{{background:#1d4ed8;color:#fff;border:0;border-radius:5px;padding:9px 18px;font:500 15px Inter,sans-serif;cursor:pointer;
        display:flex;align-items:center;gap:8px}} button:hover{{background:#2563eb}}
 pre{{margin:0;padding:16px;font:13.5px/1.6 'JetBrains Mono',Consolas,monospace;overflow:auto;flex:1;white-space:pre-wrap;word-break:break-word}}
</style>
<div class="card"><div class="hd"><span>
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#94a3b8" stroke-width="2"><path d="M6 3h9l4 4v14H6z"/><path d="M9 11h6M9 15h6"/></svg>
Remediation Script ({esc(s["language"])})</span>
<button id="b"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="8" y="8" width="12" height="12" rx="2"/>
<path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/></svg><span id="t">Copy</span></button></div>
<pre id="code">{body}</pre></div>
<script>
document.getElementById('b').onclick = async () => {{
  const text = document.getElementById('code').innerText;
  try {{ await navigator.clipboard.writeText(text); }}
  catch (e) {{ const ta=document.createElement('textarea'); ta.value=text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }}
  const t=document.getElementById('t'); t.textContent='Copied!'; setTimeout(()=>t.textContent='Copy',1500);
}};
</script>""", height=height)


def _list(results: list[dict], selected: str) -> None:
    widths = [1.1, 1.1, 1.2, 1]
    with st.container(key="card_scripts"):
        md('<p class="card-title" style="margin-bottom:1rem">Remediation Scripts</p>')
        with st.container(key="table_head"):
            for col, label in zip(st.columns(widths), ["ID", "Related Path", "Status", "Action"]):
                col.markdown(f'<div class="th">{label}</div>', unsafe_allow_html=True)
        for r in sorted(results, key=lambda x: x["script"]["script_id"]):
            sid = r["script"]["script_id"]
            with st.container(key=f"row_{'sel' if sid == selected else 'n'}_{sid}"):
                c = st.columns(widths, vertical_alignment="center")
                c[0].markdown(f'<div class="td id">{esc(sid)}</div>', unsafe_allow_html=True)
                c[1].markdown(f'<div class="td id">{esc(r["path_id"])}</div>', unsafe_allow_html=True)
                c[2].markdown(badge(_status(r["script"])), unsafe_allow_html=True)
                if c[3].button("View", key=f"view_{sid}", width="stretch"):
                    st.session_state.selected_script = sid
                    st.rerun()


def _status(script: dict) -> str:
    return "Passed" if all(script["checks"].values()) else "Failed"


def _details(r: dict) -> None:
    s = r["script"]
    passed = all(s["checks"].values())
    ext = "ps1" if s["language"] == "PowerShell" else "sh"
    with st.container(key="card_script_details"):
        h, c2 = st.columns([2.7, 1.1], vertical_alignment="center")
        h.markdown('<p class="card-title">Script Details</p>', unsafe_allow_html=True)
        with c2:
            st.download_button("Download", data=s["code"], file_name=f"{s['script_id']}.{ext}", mime="text/plain",
                               icon=":material/download:", width="stretch", disabled=not passed,
                               help=None if passed else "Only scripts that pass validation can be downloaded")

        tries = s.get("attempts", 1)
        if tries == 1:
            attempts = "1 of 3 · passed first time" if passed else "1 of 3"
        elif passed:
            attempts = f"{tries} of 3 · corrected by the agent after validation errors"
        else:
            attempts = f"{tries} of 3 · still failing after {tries} attempts"
        checks = "".join(
            f'<span class="check {"ok" if ok else "bad"}">{name} Check{ICON["check" if ok else "cross"]}</span>'
            for name, ok in s["checks"].items())
        md(f"""
        <div class="kv" style="grid-template-columns:150px 1fr;align-items:center">
        <b>Script ID</b><span>{esc(s["script_id"])}</span>
        <b>Related Path</b><span>{esc(r["path_id"])} ({esc(ARROW.join(r["nodes"]))})</span>
        <b>Attempts</b><span>{attempts}</span>
        <b>Validation</b><div class="checks">{checks}</div></div>
        """)
        _code_card(r)
        issues = ""
        if s["issues"]:
            issues = ('<div class="issues" style="margin:0"><b>This script failed validation and is not presented '
                      'as a validated script.</b><ul>'
                      + "".join(f"<li>{esc(i)}</li>" for i in s["issues"]) + "</ul></div>")
        note = (f'<div class="note" style="margin:0">{ICON["info"]}<span>Note: Please review the script before '
                'deployment. Scripts are not automatically executed.</span></div>')
        md(f'<div style="display:flex;flex-direction:column;gap:.75rem;margin-top:-.4rem">{issues}{note}</div>')


def render() -> None:
    page_header("Remediation Script", "Review and validate generated remediation scripts")
    results: list[dict] | None = st.session_state.analysis
    if not results:
        empty_state()
        return

    ids = [r["script"]["script_id"] for r in results]
    selected = st.session_state.selected_script if st.session_state.selected_script in ids else sorted(ids)[0]
    left, right = st.columns([1, 1.15], gap="small")
    with left:
        _list(results, selected)
    with right:
        _details(next(r for r in results if r["script"]["script_id"] == selected))