import streamlit as st

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

:root{
  --navy:#111b33; --blue:#1d4ed8; --blue-600:#2563eb; --blue-50:#eaf1ff; --blue-100:#dbe7ff;
  --bg:#f5f7fc; --card:#ffffff; --border:#e3e8f2; --text:#0f172a; --muted:#475569; --soft:#64748b;
  --red:#dc2626; --red-50:#fdecee; --amber:#ea7a0c; --amber-50:#fdf1e4; --green:#0f9d58; --green-50:#e2f5ea;
}
html, body, .stApp, .stApp *:not([data-testid="stIconMaterial"]):not(code):not(pre){font-family:'Inter',system-ui,sans-serif}
.stApp{background:var(--bg); color:var(--text)}

/* hide Streamlit chrome */
header[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stDecoration"], footer, #MainMenu,
[data-testid="stSidebarCollapseButton"], [data-testid="stSidebarCollapsedControl"], [data-testid="stExpandSidebarButton"],
[data-testid="stStatusWidget"]{display:none !important}
.block-container{padding:2rem 2rem 2rem 2rem !important; max-width:none !important}

/* ---------------- sidebar ---------------- */
section[data-testid="stSidebar"]{background:var(--navy) !important; width:300px !important; min-width:300px !important; max-width:300px !important}
section[data-testid="stSidebar"] > div{background:var(--navy)}
section[data-testid="stSidebar"] [data-testid="stSidebarHeader"]{display:none}
section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"]{padding:1.6rem 1rem 1rem 1rem; width:100% !important; max-width:none !important}
section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] > div{width:100% !important}
section[data-testid="stSidebar"] [data-testid="stVerticalBlock"], section[data-testid="stSidebar"] [data-testid="stElementContainer"], section[data-testid="stSidebar"] .stButton{width:100% !important}
section[data-testid="stSidebar"] .stButton button > div{width:100%; justify-content:flex-start}
section[data-testid="stSidebar"] .stButton button > div > span{display:flex; align-items:center}
section[data-testid="stSidebar"] .stButton button p{white-space:nowrap; text-align:left}
section[data-testid="stSidebar"] .stButton button{
  background:transparent; border:none; color:#e5e9f2; width:100%; justify-content:flex-start;
  padding:.7rem 1.1rem; min-height:56px; border-radius:6px; font-size:1.05rem; font-weight:500; box-shadow:none}
section[data-testid="stSidebar"] .stButton button p{font-size:1.05rem}
section[data-testid="stSidebar"] .stButton button:hover{background:rgba(255,255,255,.07); color:#fff}
section[data-testid="stSidebar"] .stButton button:focus:not(:active){color:#fff; border:none}
section[data-testid="stSidebar"] .stButton button[data-testid="stBaseButton-primary"]{background:var(--blue); color:#fff}
section[data-testid="stSidebar"] .stButton button [data-testid="stIconMaterial"]{font-size:1.5rem; margin-right:.6rem}
section[data-testid="stSidebar"] .st-key-sb_bottom{position:fixed; bottom:1.5rem; left:1rem; width:268px !important; border-top:1px solid rgba(255,255,255,.15); padding-top:1.5rem}
.brand{display:flex; white-space:nowrap; align-items:center; gap:.75rem; color:#fff; font-weight:600; font-size:1.2rem; line-height:1.2; margin:0 0 2.6rem .4rem}
.brand svg{width:54px; height:54px; flex:none}

/* ---------------- page header ---------------- */
.page-title{font-size:1.9rem !important; font-weight:700; color:var(--text); margin:0; line-height:1.2}
.page-sub{font-size:1.12rem !important; color:#1e3a8a; margin:.15rem 0 0}
.user-chip{display:flex; align-items:center; justify-content:flex-end; gap:.6rem; font-weight:500; color:var(--text)}
.user-chip .av{width:38px; height:38px; border-radius:50%; background:#e2e8f0; display:grid; place-items:center; overflow:hidden}
.user-chip .av svg{width:30px; height:30px; margin-top:8px}

/* ---------------- cards ---------------- */
[class*="st-key-card_"]{background:var(--card); border:1px solid var(--border); border-radius:12px; padding:1.25rem 1.25rem 1.5rem}
.card-title{font-size:1.4rem !important; font-weight:700; margin:0}
.card-title.sm{font-size:1.15rem !important}
.muted{color:var(--soft)}

/* summary stat cards */
.stat{display:flex; align-items:center; gap:1.6rem; padding:1.3rem 2rem; border-radius:10px; border:1px solid var(--border); position:relative; overflow:hidden; min-height:100px}
.stat .n{font-size:2rem; font-weight:700; line-height:1}
.stat .l{font-size:1.1rem; margin-top:.45rem}
.stat svg.ic{width:46px; height:46px; flex:none}
.stat.high{background:#fff4f5; border-color:#f8dadd} .stat.high .l{color:var(--red)} .stat.high .ic{color:#ef2b2d}
.stat.medium{background:#fffaf2; border-color:#f6e6cf} .stat.medium .ic{color:#f97316}
.stat.low{background:var(--blue-100); border-color:var(--blue-100)} .stat.low .ic{color:var(--blue)}
.stat.green{background:#f2fbf6; border-color:#d7f0e1} .stat.green .ic{color:var(--green)}
.stat.violet{background:#f6f3ff; border-color:#e6e0fb} .stat.violet .ic{color:#7c3aed}
.stat .spark{position:absolute; right:0; bottom:0; width:55%; height:70%; opacity:.55}

/* table */
.th{font-weight:600; color:var(--text); font-size:.98rem; padding:.5rem 0}
.td{font-size:1rem; color:var(--text)} .td.id{font-weight:700; font-size:1.08rem} .td.score{font-weight:600; font-size:1.1rem}
[class*="st-key-row_"]{border-bottom:1px solid var(--border); padding:.85rem .75rem; border-radius:0; gap:0}
[class*="st-key-row_sel_"]{background:var(--blue-50); border:1px solid #3b82f6}
.table-head{border-top:1px solid var(--border); border-bottom:1px solid var(--border); padding:.4rem .75rem}

/* badges */
.badge{display:inline-block; padding:.3rem 1.05rem; border-radius:999px; font-size:1rem; font-weight:500; white-space:nowrap}
.badge.High,.badge.Failed{background:var(--red-50); color:var(--red)}
.badge.Medium{background:var(--amber-50); color:var(--amber)}
.badge.Low{background:var(--blue-100); color:var(--blue)}
.badge.Passed,.badge.Valid{background:var(--green-50); color:#15803d}
.badge.Pending{background:#eef2f7; color:var(--soft)}
.badge.outline{border:1px solid #f3a3a3; padding:.35rem 1.9rem; font-size:1.1rem}

/* buttons (main area) */
.main .stButton button[data-testid="stBaseButton-secondary"], .stMain .stButton button[data-testid="stBaseButton-secondary"],
.stMain .stDownloadButton button{
  background:#fff; color:var(--blue); border:1px solid #93b4f5; border-radius:7px; font-weight:500}
.stMain .stButton button[data-testid="stBaseButton-secondary"]:hover, .stMain .stDownloadButton button:hover{background:var(--blue-50); border-color:var(--blue); color:var(--blue)}
.stMain .stButton button[data-testid="stBaseButton-primary"]{background:var(--blue); border-color:var(--blue); border-radius:7px; font-weight:500}
.stMain .stButton button[data-testid="stBaseButton-primary"]:hover{background:var(--blue-600)}
.stMain .stDownloadButton button{color:var(--text); border-color:#cbd5e1}
.st-key-inspect_btn button{min-height:58px; padding:0 2rem; color:var(--text) !important; border-color:#cbd5e1 !important}
.st-key-inspect_btn button p{font-size:1.15rem; font-weight:600; white-space:nowrap}
.st-key-inspect_btn button [data-testid="stIconMaterial"]{color:var(--blue)}

/* details */
.kv{display:grid; grid-template-columns:170px 1fr; row-gap:.95rem; font-size:1.05rem; margin:1rem 0}
.kv b{font-weight:600}
.sec{font-weight:700; font-size:1.1rem; margin:1.3rem 0 .6rem; display:flex; align-items:center; gap:.4rem}
.sec svg{width:18px; height:18px; color:var(--blue-600)}
.mitre{display:grid; grid-template-columns:repeat(auto-fill,minmax(150px,1fr)); gap:.5rem}
.chip{border:1px solid #a9c2f2; background:#f3f7ff; border-radius:6px; text-align:center; padding:.45rem .3rem}
.chip .tid{color:var(--blue); font-weight:700} .chip .tn{font-size:.9rem; color:var(--text)} .chip .tq{font-size:.75rem; color:var(--soft)}
.checks{display:flex; flex-wrap:wrap; gap:.5rem; align-items:center}
.check{display:inline-flex; align-items:center; gap:.45rem; border-radius:999px; padding:.35rem .5rem .35rem .8rem; font-size:.9rem}
.check.ok{background:var(--green-50); color:#14532d} .check.ok svg{color:#16a34a}
.check.bad{background:var(--red-50); color:#7f1d1d} .check.bad svg{color:var(--red)}
.check svg{width:20px; height:20px}
.note{display:flex; gap:1rem; background:var(--blue-50); border:1px solid #b9cdf5; border-radius:6px; padding:1.4rem 1.2rem; color:#1e293b; font-size:.98rem; margin-top:1rem}
.note svg{width:24px; height:24px; color:var(--blue); flex:none}
.issues{background:var(--red-50); border:1px solid #f5c2c7; border-radius:6px; padding:.9rem 1.1rem; color:#7f1d1d; font-size:.92rem; margin-top:1rem}
.issues ul{margin:.4rem 0 0 1.1rem; padding:0}
.breakdown{display:flex; gap:.5rem; flex-wrap:wrap; font-size:.85rem; color:var(--soft); margin-top:.4rem}
.breakdown span{background:#f1f5f9; border-radius:6px; padding:.2rem .55rem}

/* dashboard */
[data-testid="stFileUploaderDropzone"]{background:#fff; border:2px dashed #b7c6e6; border-radius:10px; padding:1.6rem}
.valid-card{border-radius:10px; padding:1rem 1.25rem; border:1px solid}
.valid-card.ok{background:#f1fbf5; border-color:#bfe8cf} .valid-card.bad{background:#fff5f5; border-color:#f5c2c7} .valid-card.idle{background:#fff; border-color:var(--border)}
.valid-head{display:flex; justify-content:space-between; align-items:center; font-weight:700; font-size:1.05rem; margin-bottom:.6rem}
.valid-item{display:flex; align-items:center; gap:.55rem; margin:.3rem 0; font-size:.95rem}
.valid-item svg{width:18px; height:18px}
.valid-item.ok svg{color:#16a34a} .valid-item.bad svg{color:var(--red)} .valid-item.idle svg{color:#cbd5e1}
.or{display:flex; align-items:center; justify-content:center; height:100%; color:var(--soft); font-size:1.05rem; min-height:120px}
.empty{text-align:center; padding:3rem 1rem; color:var(--soft)}

/* login */
.st-key-login_card{background:#fff; border:1px solid var(--border); border-radius:12px; padding:2.2rem 2.2rem 2.4rem; margin-top:12vh; box-shadow:0 1px 2px rgba(15,23,42,.04)}
.st-key-login_card [data-testid="stForm"]{border:none; padding:0}
.st-key-login_card .stTextInput label p{font-size:1rem; font-weight:500; color:var(--text)}
.st-key-login_card input{height:46px; background:#fff}
.st-key-login_card [data-baseweb="input"], .st-key-login_card [data-baseweb="base-input"]{background:#fff; border-color:#d5dbe6; border-radius:7px}
.st-key-login_card .stFormSubmitButton button p{font-size:1.1rem}
.st-key-login_card .stFormSubmitButton button{background:var(--blue); color:#fff; border:none; height:48px; border-radius:7px; margin-top:.6rem}
.st-key-login_card .stFormSubmitButton button:hover{background:var(--blue-600); color:#fff}
.login-brand{display:flex; align-items:center; gap:.8rem; justify-content:center}
.login-brand svg{width:46px; height:46px; color:var(--text)}
.login-brand h1{white-space:nowrap; font-size:1.85rem !important; font-weight:600 !important; margin:0; padding:0 !important; color:var(--text)}
.login-sub{text-align:center; color:var(--muted); font-size:1.1rem !important; margin:.6rem 0 1.4rem}
</style>
"""

LOGIN_ONLY_CSS = """
<style>
section[data-testid="stSidebar"]{display:none !important}
</style>
"""


def inject_css(login: bool = False) -> None:
    st.markdown(CSS, unsafe_allow_html=True)
    if login:
        st.markdown(LOGIN_ONLY_CSS, unsafe_allow_html=True)