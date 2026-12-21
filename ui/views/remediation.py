import streamlit as st
import streamlit.components.v1 as components

from ui.components import ICON, badge, esc, md, page_header
from ui.views.attack_paths import ARROW, empty_state


def _script_state(script: dict) -> tuple[str, str]:
    """Return (label, tone) where tone is 'pass', 'warn', or 'fail'."""
    checks = script.get("checks") or {}
    if not checks or not all(checks.values()):
        return "Failed", "fail"

    code = script.get("code") or ""
    exec_lines = [
        line.strip()
        for line in code.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not exec_lines:
        return "Failed", "fail"

    if all(line.lower().startswith("get-hotfix") for line in exec_lines):
        return "Review Needed", "warn"

    return "Passed", "pass"


def _status_badge(label: str, tone: str) -> str:
    """Reuse existing badge() for Passed/Failed; render inline amber pill for Review Needed."""
    if tone == "warn":
        return (
            '<span style="display:inline-flex;align-items:center;justify-content:center;'
            'background:#fef3c7;color:#92400e;border:1px solid #fcd34d;border-radius:999px;'
            'padding:4px 12px;font-size:.82rem;font-weight:600;white-space:nowrap">'
            f'{esc(label)}</span>'
        )
    return badge(label)


def _code_card(r: dict, disabled: bool = False) -> None:
    """Dark code panel with its own Copy button (disabled on failed scripts for FR13)."""
    s = r["script"]
    code = s.get("code") or ""
    lines = []
    for line in code.rstrip("\n").splitlines():
        color = "#7fc97f" if line.lstrip().startswith("#") else "#e9e48a"
        lines.append(f'<span style="color:{color}">{esc(line) or "&nbsp;"}</span>')
    body = "\n".join(lines)
    height = min(560, max(300, 70 + 21 * len(lines)))

    btn_attr = ' disabled title="Copy disabled: script failed validation"' if disabled else ""
    btn_label = "Copy Disabled" if disabled else "Copy"
    copy_script = "" if disabled else """
<script>
document.getElementById('b').onclick = async () => {
  const text = document.getElementById('code').innerText;
  try { await navigator.clipboard.writeText(text); }
  catch (e) { const ta=document.createElement('textarea'); ta.value=text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
  const t=document.getElementById('t'); t.textContent='Copied!'; setTimeout(()=>t.textContent='Copy',1500);
};
</script>"""

    components.html(f"""
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@500&family=JetBrains+Mono&display=swap" rel="stylesheet">
<style>
 body{{margin:0}} .card{{background:#0b1220;border-radius:6px;overflow:hidden;border:1px solid #1e293b;height:{height}px;box-sizing:border-box;display:flex;flex-direction:column}}
 .hd{{background:#1e293b;display:flex;justify-content:space-between;align-items:center;padding:8px 10px 8px 14px;
      font:500 15px Inter,sans-serif;color:#f1f5f9}}
 .hd span{{display:flex;align-items:center;gap:10px}}
 button{{background:#1d4ed8;color:#fff;border:0;border-radius:5px;padding:9px 18px;font:500 15px Inter,sans-serif;cursor:pointer;
        display:flex;align-items:center;gap:8px}} button:hover{{background:#2563eb}}
 button:disabled{{background:#475569;color:#cbd5e1;cursor:not-allowed;opacity:.7}} button:disabled:hover{{background:#475569}}
 pre{{margin:0;padding:16px;font:13.5px/1.6 'JetBrains Mono',Consolas,monospace;overflow:auto;flex:1;white-space:pre-wrap;word-break:break-word}}
</style>
<div class="card"><div class="hd"><span>
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#94a3b8" stroke-width="2"><path d="M6 3h9l4 4v14H6z"/><path d="M9 11h6M9 15h6"/></svg>
Remediation Script ({esc(s["language"])})</span>
<button id="b"{btn_attr}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="8" y="8" width="12" height="12" rx="2"/>
<path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/></svg><span id="t">{btn_label}</span></button></div>
<pre id="code">{body}</pre></div>{copy_script}""", height=height)


def _list(results: list[dict], selected: str) -> None:
    widths = [1.1, 1.1, 1.2, 1]
    with st.container(key="card_scripts"):
        md('<p class="card-title" style="margin-bottom:1rem">Remediation Scripts</p>')
        with st.container(key="table_head"):
            for col, label in zip(st.columns(widths), ["ID", "Related Path", "Status", "Action"]):
                col.markdown(f'<div class="th">{label}</div>', unsafe_allow_html=True)
        for r in sorted(results, key=lambda x: x["script"]["script_id"]):
            sid = r["script"]["script_id"]
            label, tone = _script_state(r["script"])
            with st.container(key=f"row_{'sel' if sid == selected else 'n'}_{sid}"):
                c = st.columns(widths, vertical_alignment="center")
                c[0].markdown(f'<div class="td id">{esc(sid)}</div>', unsafe_allow_html=True)
                c[1].markdown(f'<div class="td id">{esc(r["path_id"])}</div>', unsafe_allow_html=True)
                c[2].markdown(_status_badge(label, tone), unsafe_allow_html=True)
                if c[3].button("View", key=f"view_{sid}", width="stretch"):
                    st.session_state.selected_script = sid
                    st.rerun()


def _status(script: dict) -> str:
    return _script_state(script)[0]


def _details(r: dict) -> None:
    s = r["script"]
    code = s.get("code") or ""
    label, tone = _script_state(s)
    failed = tone == "fail"
    ext = "ps1" if "powershell" in s["language"].lower() else "sh"

    if failed:
        dl_help = "Only scripts that pass validation can be downloaded"
    elif tone == "warn":
        dl_help = "Review needed: patch check only; add patching or firewall rules manually"
    else:
        dl_help = None

    with st.container(key="card_script_details"):
        h, c2 = st.columns([2.7, 1.1], vertical_alignment="center")
        h.markdown('<p class="card-title">Script Details</p>', unsafe_allow_html=True)
        with c2:
            st.download_button("Download", data=code, file_name=f"{s['script_id']}.{ext}", mime="text/plain",
                               icon=":material/download:", width="stretch", disabled=failed, help=dl_help)

        tries = s.get("attempts", 1)
        if failed:
            attempts = "1 of 3 · failed validation" if tries == 1 else f"{tries} of 3 · still failing after {tries} attempts"
        elif tone == "warn":
            attempts = f"{tries} of 3 · patch check only (review needed)"
        elif tries == 1:
            attempts = "1 of 3 · passed first time"
        else:
            attempts = f"{tries} of 3 · corrected by the agent after validation errors"

        checks = "".join(
            f'<span class="check {"ok" if ok else "bad"}">{name} Check{ICON["check" if ok else "cross"]}</span>'
            for name, ok in (s.get("checks") or {}).items())
        md(f"""
        <div class="kv" style="grid-template-columns:150px 1fr;align-items:center">
        <b>Script ID</b><span>{esc(s["script_id"])}</span>
        <b>Related Path</b><span>{esc(r["path_id"])} ({esc(ARROW.join(r["nodes"]))})</span>
        <b>Attempts</b><span>{attempts}</span>
        <b>Validation</b><div class="checks">{checks}</div></div>
        """)
        _code_card(r, disabled=failed)

        alerts = ""
        if failed:
            issue_items = s.get("issues") or ["Script contains no executable remediation commands."]
            alerts = (
                '<div class="issues" style="margin:0"><b>This script failed validation and is not presented '
                'as a validated script. Copying and downloading are disabled.</b><ul>'
                + "".join(f"<li>{esc(i)}</li>" for i in issue_items) + "</ul></div>"
            )
        elif tone == "warn":
            alerts = (
                '<div style="margin:0;padding:12px 14px;border-radius:6px;background:#fef3c7;'
                'border:1px solid #fcd34d;color:#92400e;font-size:.92rem;line-height:1.45">'
                '<b>Review Needed:</b> This script only verifies installed patches (<code>Get-HotFix</code>). '
                'Manual patching or firewall rules are required before deployment.</div>'
            )
        elif "no local vendor fix or port metadata found" in code.lower():
            alerts = (
                '<div style="margin:0;padding:12px 14px;border-radius:6px;background:#fef3c7;'
                'border:1px solid #fcd34d;color:#92400e;font-size:.92rem;line-height:1.45">'
                '<b>Partial Fallback:</b> One or more steps had no local fix or port metadata and fell back '
                'to <code>Get-HotFix</code>. Review those steps manually.</div>'
            )

        note = (f'<div class="note" style="margin:0">{ICON["info"]}<span>Note: Please review the script before '
                'deployment. Scripts are not automatically executed.</span></div>')
        md(f'<div style="display:flex;flex-direction:column;gap:.75rem;margin-top:-.4rem">{alerts}{note}</div>')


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