from __future__ import annotations

import html as _html
import json

import streamlit as st
import streamlit.components.v1 as components

from ui import state


def md(markup: str) -> None:
    """Render raw HTML. Lines are stripped so Markdown never turns indented HTML into code blocks."""
    st.markdown("".join(line.strip() for line in markup.splitlines()), unsafe_allow_html=True)


def esc(text: str) -> str:
    return _html.escape(str(text))


# ------------------------------------------------------------------ icons
def _svg(body: str, extra: str = "") -> str:
    return (f'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
            f'stroke-linecap="round" stroke-linejoin="round" {extra}>{body}</svg>')


ICON = {
    "shield": _svg('<path d="M12 2.5 4 5.5v6c0 5 3.4 8.9 8 10 4.6-1.1 8-5 8-10v-6z"/>'
                   '<path d="M12 5.2 6.6 7.3v4.3c0 3.5 2.3 6.3 5.4 7.2 3.1-.9 5.4-3.7 5.4-7.2V7.3z" stroke-width="1.2"/>'
                   '<rect x="9.4" y="11" width="5.2" height="4.2" rx=".7"/><path d="M10.5 11V9.8a1.5 1.5 0 0 1 3 0V11"/>'),
    "user": _svg('<circle cx="12" cy="7.5" r="4.5" fill="#1f2937"/><path d="M3 21.5c0-4.8 4-7.8 9-7.8s9 3 9 7.8z" fill="#1f2937"/>', 'stroke="none"'),
    "caret": _svg('<path d="m6 9 6 6 6-6" stroke-width="2.4"/>', 'class="caret"'),
    "warn": _svg('<path d="M12 2.5 1.5 21h21z" fill="currentColor" stroke="none"/><path d="M12 9v6" stroke="#fff" stroke-width="2.2"/>'
                 '<circle cx="12" cy="18" r="1.2" fill="#fff" stroke="none"/>', 'class="ic"'),
    "network": _svg('<path d="M12 5 5.5 17.5M12 5l6.5 12.5M5.5 18h13" stroke-width="2"/><circle cx="12" cy="5" r="3" fill="currentColor"/>'
                    '<circle cx="5" cy="18.5" r="3" fill="currentColor"/><circle cx="19" cy="18.5" r="3" fill="currentColor"/>', 'class="ic"'),
    "shieldcheck": _svg('<path d="M12 2.5 4 5.5v6c0 5 3.4 8.9 8 10 4.6-1.1 8-5 8-10v-6z" fill="currentColor" stroke="none"/>'
                        '<path d="m8.5 12 2.5 2.5 4.5-5" stroke="#fff" stroke-width="2.2"/>', 'class="ic"'),
    "clock": _svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>', 'class="ic"'),
    "check": _svg('<circle cx="12" cy="12" r="10" fill="currentColor" stroke="none"/><path d="m7.5 12.3 3 3 6-6.3" stroke="#fff" stroke-width="2.4"/>'),
    "cross": _svg('<circle cx="12" cy="12" r="10" fill="currentColor" stroke="none"/><path d="m8.5 8.5 7 7m0-7-7 7" stroke="#fff" stroke-width="2.4"/>'),
    "dot": _svg('<circle cx="12" cy="12" r="9"/>'),
    "info": _svg('<circle cx="12" cy="12" r="10" fill="currentColor" stroke="none"/><path d="M12 11v6" stroke="#fff" stroke-width="2.4"/>'
                 '<circle cx="12" cy="7.5" r="1.3" fill="#fff" stroke="none"/>'),
    "impact": _svg('<path d="M12 4v16M7 9h10" stroke-width="2.2"/>'),
}

SPARK = {
    "red": "#f19aa0", "amber": "#f5b979", "blue": "#93b4f5", "green": "#86d9a8", "violet": "#c4b5fd",
}


def spark(color: str) -> str:
    return (f'<svg class="spark" viewBox="0 0 200 60" preserveAspectRatio="none"><path d="M0 55 C25 55 35 30 60 32 '
            f'S95 50 115 38 S150 8 170 20 S190 40 200 30" fill="none" stroke="{SPARK[color]}" stroke-width="1.6"/></svg>')


# ------------------------------------------------------------------ layout
def sidebar() -> None:
    with st.sidebar:
        md(f'<div class="brand">{ICON["shield"]}<span>Agentic<br>Security Analyst</span></div>')
        for page, label, icon in state.NAV:
            active = st.session_state.page == page
            if st.button(label, key=f"nav_{page}", icon=icon, type="primary" if active else "secondary",
                         width="stretch"):
                state.go(page)
        with st.container(key="sb_bottom"):
            if st.button("Logout", key="nav_logout", icon=":material/logout:", width="stretch"):
                state.logout()


def page_header(title: str, subtitle: str) -> None:
    left, right = st.columns([5, 1], vertical_alignment="top")
    with left:
        md(f'<p class="page-title">{esc(title)}</p><p class="page-sub">{esc(subtitle)}</p>')
    with right:
        md(f'<div class="user-chip"><span class="av">{ICON["user"]}</span>'
            f'{esc(st.session_state.admin_id or "Admin")}{ICON["caret"]}</div>')
    st.write("")


def badge(text: str, extra: str = "") -> str:
    return f'<span class="badge {esc(text)} {extra}">{esc(text)}</span>'


def stat_card(kind: str, icon: str, number: str, label: str, spark_color: str | None = None) -> None:
    md(f'<div class="stat {kind}">{ICON[icon]}<div><div class="n">{esc(number)}</div>'
       f'<div class="l">{esc(label)}</div></div>{spark(spark_color) if spark_color else ""}</div>')


def copy_button(text: str, label: str = "Copy", height: int = 44, variant: str = "outline") -> None:
    """Clipboard button. Streamlit has none built in, so this is a tiny HTML component."""
    style = {
        "outline": "background:#fff;color:#0f172a;border:1px solid #cbd5e1;",
        "solid": "background:#1d4ed8;color:#fff;border:1px solid #1d4ed8;",
    }[variant]
    components.html(f"""
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@500&display=swap" rel="stylesheet">
<style>body{{margin:0}} button{{{style}width:100%;height:{height - 4}px;border-radius:7px;font:500 15px Inter,sans-serif;
cursor:pointer;display:flex;align-items:center;justify-content:center;gap:8px}} button:hover{{filter:brightness(.96)}}</style>
<button id="b"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/></svg>
<span id="t">{esc(label)}</span></button>
<script>
const text = {json.dumps(text)};
document.getElementById('b').onclick = async () => {{
  try {{ await navigator.clipboard.writeText(text); }}
  catch (e) {{ const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta);
               ta.select(); document.execCommand('copy'); ta.remove(); }}
  const t = document.getElementById('t'); t.textContent = 'Copied!'; setTimeout(() => t.textContent = {json.dumps(label)}, 1500);
}};
</script>""", height=height)


# ------------------------------------------------------------------ dashboard pieces
def time_ago(ts) -> str:
    """'Just now', '5 min ago', '2 h ago' or a date."""
    from datetime import datetime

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


def is_valid(v: dict | None) -> bool:
    return bool(v and v["format_ok"] and v["fields_ok"] and v["types_ok"])


def validation_card(v: dict | None, file_name: str | None) -> None:
    """The JSON Validation box: three checks plus any error messages."""
    labels = ["JSON format correct", "Required fields found", "Data types validated"]
    if v is None:
        cls, head, states = "idle", badge("Pending"), ["idle"] * 3
    else:
        cls = "ok" if is_valid(v) else "bad"
        head = badge("Valid" if is_valid(v) else "Failed")
        states = ["ok" if v[k] else "bad" for k in ("format_ok", "fields_ok", "types_ok")]

    icon = {"ok": ICON["check"], "bad": ICON["cross"], "idle": ICON["dot"]}
    name = f' <span class="file-name">· {esc(file_name)}</span>' if file_name else ""
    rows = "".join(f'<div class="valid-item {s}">{icon[s]}{t}</div>' for s, t in zip(states, labels))
    errors = ""
    if v is not None and v["errors"]:
        items = "".join(f"<li>{esc(e)}</li>" for e in v["errors"][:8])
        errors = f'<div class="issues compact"><b>Validation errors</b><ul>{items}</ul></div>'

    md(f'<div class="valid-card {cls}">'
       f'<div class="valid-head"><span class="valid-item {cls}">{icon[cls]}JSON Validation{name}</span>{head}</div>'
       f'{rows}{errors}</div>')
