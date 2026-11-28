"""Tableau de bord analyste CyberTron (Streamlit) - doc. technique §7.

Interface « salle de contrôle » : rail de navigation, file d'incidents permanente et quatre vues.
Contrôle (flux suspects, journal brut, aperçu), Enquête (dossier d'un incident et validation humaine),
Analyse (chronologie, mesures avant / après, adaptation du modèle) et Journal d'audit. Lancement, depuis le dossier du projet :

    streamlit run dashboard/app.py

Identité visuelle : celle des rapports du projet (palette teal, Cambria pour les titres,
Calibri pour le texte, motif de circuits de la page de garde). L'ambre est réservé à ce qui
attend une action humaine. Les tableaux sont rendus en HTML : aucune dépendance à pyarrow.
"""

from __future__ import annotations

import html
import io
import json
import math
import re
import struct
import sys
import time
import wave
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
ASSETS = Path(__file__).resolve().parent / "assets"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cybertron import auth  # noqa: E402
from cybertron.agent import CyberTronAgent  # noqa: E402
from cybertron.config import load_config  # noqa: E402
from cybertron.connector import read_status  # noqa: E402
from cybertron.features import FEATURE_LABELS  # noqa: E402
from cybertron import dvwa  # noqa: E402
from cybertron.injection import ScenarioError, inject, scenarios_from_config  # noqa: E402
from cybertron.labnet import lab_networks  # noqa: E402
from cybertron.parser import read_jsonl  # noqa: E402
from cybertron.ml import read_registry  # noqa: E402
from cybertron.pipeline import evaluate  # noqa: E402
from cybertron.playbooks import PENDING  # noqa: E402
from cybertron.report import ATTACK_FR, export_audit, incident_report  # noqa: E402

st.set_page_config(page_title="CyberTron · Supervision SOC",
                   page_icon=str(ASSETS / "favicon.png") if (ASSETS / "favicon.png").exists() else "🛡️", layout="wide",
                   initial_sidebar_state="collapsed")  # réglages repliés : le rail porte la navigation

# --------------------------------------------------------------------------- jetons de design
# Thème sombre : l'identité teal des rapports transposée sur un fond abyssal
TEAL, DEEP, MINT, PALE, INK, MUTED, LINE = "#6FD6CC", "#00363A", "#5EC8C0", "#0F2F33", "#D6ECE9", "#8DB2AE", "#1C4A50"
BG, SURFACE, HEAD = "#041416", "#0A2427", "#005157"
HUMAN, HUMAN_BG = "#F5A524", "rgba(245,165,36,.12)"
SEV = {"Critique": "#F87171", "Élevé": "#FB923C", "Moyen": "#FACC15", "Faible": "#94A3B8"}
STATUS = {  # libellé, couleur du texte, fond
    "AUTO_EXECUTED": ("Exécuté", MINT, "rgba(94,200,192,.12)"),
    PENDING: ("À valider", HUMAN, HUMAN_BG),
    "EXECUTED": ("Quarantaine", "#4ADE80", "rgba(74,222,128,.12)"),
    "REJECTED": ("Faux positif", MUTED, "rgba(141,178,174,.12)"),
    "ESCALATED": ("Escaladé", "#C4B5FD", "rgba(196,181,253,.12)"),
}
VIEWS = ["Contrôle", "Enquête", "Analyse", "Audit"]


st.markdown(f"""
<style>
:root {{ --teal:{TEAL}; --deep:{DEEP}; --mint:{MINT}; --pale:{PALE}; --ink:{INK}; --muted:{MUTED};
        --line:{LINE}; --human:{HUMAN}; --human-bg:{HUMAN_BG}; --bg:{BG}; --surface:{SURFACE}; --head:{HEAD};
        --serif: Cambria, "Cambria Math", Georgia, serif;
        --sans: Calibri, Carlito, "Segoe UI", system-ui, sans-serif; }}

html, body, [class*="st-"], .stMarkdown, button, input, textarea, select {{ font-family: var(--sans); }}
/* Les icônes de Streamlit utilisent leur propre police : ne pas la remplacer */
[data-testid="stIconMaterial"], .material-symbols-rounded {{ font-family: "Material Symbols Rounded" !important; }}
.stApp {{ background:var(--bg); color:var(--ink); }}
[data-testid="stAppViewContainer"], [data-testid="stMain"] {{ background:transparent; }}

/* ===================== Fond animé : le réseau surveillé ===================== */
/* 1. Halos de lumière qui dérivent lentement */
.stApp::before {{ content:""; position:fixed; inset:-20%; z-index:0; pointer-events:none;
  background:
    radial-gradient(38% 32% at 20% 25%, rgba(94,200,192,.16), transparent 70%),
    radial-gradient(30% 28% at 80% 70%, rgba(0,92,98,.35), transparent 70%),
    radial-gradient(26% 24% at 65% 15%, rgba(111,214,204,.10), transparent 70%);
  animation:ct-drift 26s ease-in-out infinite alternate; }}
@keyframes ct-drift {{ 0% {{ transform:translate(0,0) rotate(0deg); }} 50% {{ transform:translate(4%,-3%) rotate(4deg); }}
                      100% {{ transform:translate(-3%,4%) rotate(-3deg); }} }}
/* 2. Grille de circuit qui défile, 3. vague de lumière qui la balaie */
.stApp::after {{ content:""; position:fixed; inset:0; z-index:0; pointer-events:none;
  background:
    linear-gradient(115deg, transparent 40%, rgba(159,245,236,.07) 50%, transparent 60%) 0 0 / 300% 300%,
    url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='160' height='160'><g fill='none' stroke='%235EC8C0' stroke-opacity='.10' stroke-width='1'><path d='M0 40H50L70 60H120L140 40H160'/><path d='M40 0V30L60 50V100'/><path d='M100 160V120L120 100H160'/><path d='M0 120H30L50 140V160'/></g><g fill='%235EC8C0' fill-opacity='.22'><circle cx='70' cy='60' r='2.2'/><circle cx='60' cy='50' r='1.8'/><circle cx='120' cy='100' r='2.2'/><circle cx='50' cy='140' r='1.8'/></g></svg>") 0 0 / 160px 160px;
  animation:ct-pan 70s linear infinite, ct-wave 11s ease-in-out infinite; }}
@keyframes ct-pan {{ to {{ background-position:0 0, 160px 640px; }} }}
@keyframes ct-wave {{ 0% {{ background-position:100% 100%, 0 0; }} 100% {{ background-position:-100% -100%, 160px 640px; }} }}
[data-testid="stAppViewContainer"] > * {{ position:relative; z-index:1; }}
/* En-tête Streamlit transparent ; on garde le bouton qui rouvre la barre latérale */
[data-testid="stHeader"] {{ background:transparent; }}
[data-testid="stToolbarActions"], [data-testid="stMainMenu"], [data-testid="stAppDeployButton"],
[data-testid="stDecoration"], #MainMenu, footer {{ display:none !important; }}
[data-testid="stExpandSidebarButton"] {{ display:flex !important; visibility:visible !important; }}
[data-testid="stExpandSidebarButton"] [data-testid="stIconMaterial"] {{ color:var(--teal) !important; }}
[data-testid="stMainBlockContainer"], .block-container {{ padding-top:2.6rem; padding-bottom:3rem; max-width:1320px; }}

/* Titres : comme les rapports (Cambria, filet teal) */
h1, h2, h3, h4 {{ font-family: var(--serif) !important; color:var(--teal) !important; letter-spacing:0; }}
.ct-h {{ font-family:var(--serif); color:var(--teal); font-size:1.45rem; font-weight:700;
        border-bottom:2px solid rgba(111,214,204,.45); padding-bottom:.2rem; margin:1.4rem 0 .7rem; }}
.ct-h2 {{ font-family:var(--serif); color:var(--teal); font-size:1.12rem; font-weight:700; margin:1.1rem 0 .45rem; }}
.ct-lead {{ color:var(--muted); font-size:.98rem; max-width:72ch; margin:-.2rem 0 .8rem; line-height:1.45; }}


/* Bannière d'action humaine (ambre) */
.ct-human {{ border-left:4px solid var(--human); background:var(--human-bg); color:#FBD38D; padding:10px 14px;
            margin:14px 0 4px; border-radius:2px; font-size:.97rem; }}
.ct-human b {{ color:var(--human); }}
.ct-ok {{ border-left:4px solid #4ADE80; background:rgba(74,222,128,.10); color:#BBF7D0; padding:9px 14px; border-radius:2px; }}
.ct-bad {{ border-left:4px solid #F87171; background:rgba(248,113,113,.12); color:#FECACA; padding:9px 14px; border-radius:2px; }}

/* Tableaux : identiques aux rapports */
.ct-wrap {{ overflow-x:auto; }}
.ct-table {{ width:100%; border-collapse:collapse; font-size:.88rem; }}
.ct-table th {{ background:var(--head); color:#fff; text-align:left; font-weight:700; padding:6px 9px;
               border:1px solid var(--head); white-space:nowrap; }}
.ct-table td {{ padding:6px 9px; border:1px solid var(--line); vertical-align:top; background:rgba(10,36,39,.82); }}
.ct-table tr:nth-child(even) td {{ background:rgba(15,47,51,.82); }}
.ct-table tbody tr:hover td {{ background:rgba(94,200,192,.10); }}
.ct-table td.k {{ background:rgba(0,81,87,.45) !important; color:var(--teal); font-weight:700; width:32%; }}
.ct-table td.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.ct-table td.sev {{ border-left-width:5px; }}
.ct-table code, .ct-mono {{ font-family:Consolas, "Cascadia Mono", monospace; font-size:.82rem; }}

.ct-chip {{ display:inline-block; padding:1px 9px; border-radius:999px; font-size:.8rem; font-weight:700;
           white-space:nowrap; border:1px solid currentColor; }}
.ct-sevdot {{ display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:6px; vertical-align:middle; }}

.ct-src {{ color:var(--muted); font-size:.82rem; margin-top:5px; }}

/* Répartition par sévérité */
.ct-split {{ display:flex; height:12px; border-radius:2px; overflow:hidden; margin:4px 0 6px; background:var(--pale); }}
.ct-legend {{ display:flex; gap:18px; flex-wrap:wrap; font-size:.86rem; color:var(--muted); }}

/* Chronologie d'un incident */
.ct-tl {{ list-style:none; margin:0; padding:0 0 0 16px; border-left:2px solid var(--line); }}
.ct-tl li {{ position:relative; margin:0 0 10px; padding-left:6px; font-size:.92rem; }}
.ct-tl li::before {{ content:""; position:absolute; left:-23px; top:5px; width:10px; height:10px; border-radius:50%;
                    background:var(--bg); border:2px solid var(--teal); }}
.ct-tl li.h::before {{ border-color:var(--human); background:var(--human-bg); }}
.ct-tl .t {{ color:var(--muted); font-size:.8rem; font-variant-numeric:tabular-nums; }}


/* Barre latérale : teal profond */
[data-testid="stSidebar"] {{ background:rgba(0,30,33,.92); border-right:1px solid rgba(94,200,192,.18);
                            backdrop-filter:blur(6px); }}
[data-testid="stSidebar"] * {{ color:#DDF2EF; }}
[data-testid="stSidebar"] .ct-side-name {{ font-family:var(--serif); font-size:1.5rem; font-weight:700; color:#fff; }}
[data-testid="stSidebar"] .ct-side-sub {{ font-size:.85rem; color:#9FD3CD; margin-bottom:10px; }}
[data-testid="stSidebar"] .ct-side-h {{ font-family:var(--serif); color:#fff; font-size:1.02rem; margin:16px 0 6px;
                                       border-bottom:1px solid rgba(255,255,255,.18); padding-bottom:3px; }}
[data-testid="stSidebar"] input {{ color:var(--ink) !important; }}
[data-testid="stSidebar"] [data-baseweb="input"] {{ background:var(--pale); }}
[data-testid="stSidebar"] .stButton > button {{ background:transparent; border:1px solid var(--mint); color:#fff; }}
[data-testid="stSidebar"] .stButton > button:hover {{ background:rgba(94,200,192,.2); border-color:#fff; }}
[data-testid="stSidebar"] .stButton > button:disabled {{ opacity:.45; }}
[data-testid="stSidebar"] [data-testid="stProgress"] > div > div {{ background:rgba(255,255,255,.18); }}
[data-testid="stSidebar"] [data-testid="stProgress"] > div > div > div > div {{ background:var(--mint); }}
.ct-status-line {{ font-size:.87rem; margin:3px 0; }}

/* Boutons et champs de la zone principale */
.stButton > button, .stDownloadButton > button, [data-testid="stFormSubmitButton"] > button {{
    border-radius:3px; border:1px solid var(--mint); color:var(--teal); font-weight:600; background:rgba(10,36,39,.7); }}
.stButton > button:hover, .stDownloadButton > button:hover, [data-testid="stFormSubmitButton"] > button:hover {{
    background:rgba(94,200,192,.14); border-color:var(--teal); color:#fff; box-shadow:0 0 14px rgba(94,200,192,.25); }}
[data-testid="stFormSubmitButton"] > button {{ background:var(--mint); color:#032325; }}
[data-testid="stFormSubmitButton"] > button:hover {{ background:#8BE6DD; color:#032325; }}
[data-testid="stExpander"] details, [data-testid="stForm"] {{ background:rgba(10,36,39,.78); }}
button:focus-visible, input:focus-visible, textarea:focus-visible {{ outline:3px solid var(--mint) !important; outline-offset:2px; }}
[data-testid="stExpander"] details {{ border:1px solid var(--line); border-radius:3px; }}
[data-testid="stExpander"] summary p {{ font-weight:600; }}
[data-testid="stForm"] {{ border:1px solid var(--line); border-radius:3px; }}
[data-testid="stAudio"] {{ position:absolute; width:1px; height:1px; overflow:hidden; opacity:0; }}
[data-testid="stMetricValue"] {{ font-family:var(--serif); color:var(--teal); }}

/* ===================== Mouvement : chaque animation dit quelque chose ===================== */
/* Compteurs qui défilent de l'ancienne à la nouvelle valeur */
@property --ct-n {{ syntax:'<integer>'; inherits:false; initial-value:0; }}
.ct-count {{ --ct-n: var(--to); counter-reset:ct var(--ct-n); animation:ct-count 1.1s cubic-bezier(.2,.7,.2,1); }}
.ct-count::after {{ content:counter(ct); }}
@keyframes ct-count {{ from {{ --ct-n: var(--from); }} to {{ --ct-n: var(--to); }} }}
/* Ce qui attend un humain respire doucement */
@keyframes ct-breathe {{ 50% {{ color:#FFE7C2; text-shadow:0 0 14px rgba(252,217,166,.55); }} }}
/* Nouvelle alerte : la ligne arrive et s'éclaire */
.ct-table tr.ct-new td {{ animation:ct-flash 2.6s ease-out; }}
.ct-table tr.ct-new td:first-child {{ animation:ct-flash 2.6s ease-out, ct-slide .5s ease-out; }}
@keyframes ct-flash {{ 0%,15% {{ background:rgba(94,200,192,.38); }} }}
@keyframes ct-slide {{ from {{ transform:translateX(-10px); opacity:0; }} }}
/* Répartition par sévérité qui se déploie */
.ct-split > div {{ transform-origin:left; animation:ct-grow .9s cubic-bezier(.2,.7,.2,1) both; }}
@keyframes ct-grow {{ from {{ transform:scaleX(0); }} }}
/* Chronologie qui se dessine étape par étape */
.ct-tl li {{ animation:ct-step .45s ease-out both; }}
@keyframes ct-step {{ from {{ opacity:0; transform:translateY(6px); }} }}
/* Chaîne de hash vérifiée maillon par maillon */
.ct-chain {{ display:flex; align-items:center; flex-wrap:wrap; gap:0; margin:10px 0 12px; }}
.ct-chain .blk {{ min-width:74px; padding:6px 8px; border:2px solid var(--line); border-radius:3px; font-size:.74rem;
                 text-align:center; background:var(--surface); color:var(--muted);
                 animation:ct-seal .35s ease-out both; }}
.ct-chain .blk b {{ display:block; font-family:Consolas, monospace; font-size:.72rem; color:var(--ink); }}
.ct-chain .lnk {{ width:18px; height:2px; background:var(--line); animation:ct-link .35s ease-out both; }}
.ct-chain.ok .blk {{ animation-name:ct-seal-ok; }}
.ct-chain.ok .lnk {{ animation-name:ct-link-ok; }}
.ct-chain .blk.bad {{ animation-name:ct-seal-bad !important; }}
@keyframes ct-seal-ok {{ from {{ opacity:.3; transform:scale(.92); }} to {{ border-color:var(--teal); background:var(--pale); color:var(--teal); }} }}
@keyframes ct-link-ok {{ to {{ background:var(--teal); }} }}
@keyframes ct-seal-bad {{ to {{ border-color:#B42318; background:#FDECEA; color:#B42318; }} }}
@keyframes ct-seal {{ from {{ opacity:.3; }} }}

@media (prefers-reduced-motion: reduce) {{ * {{ transition:none !important; animation:none !important; }}
  .ct-chain.ok .blk {{ border-color:var(--teal); background:var(--pale); }}
  .stApp::before, .stApp::after {{ animation:none !important; }} }}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- état partagé
@st.cache_resource
def get_agent() -> CyberTronAgent:
    agent = CyberTronAgent(load_config())
    path = Path(agent.cfg["paths"]["data_dir"]) / "live_stream.jsonl"
    agent.stream_lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    agent.stream_pos = 0
    return agent


agent = get_agent()
store = agent.store
cfg = agent.cfg


# --------------------------------------------------------------------------- composants
def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def chip(text: str, color: str, bg: str) -> str:
    return f'<span class="ct-chip" style="color:{color};background:{bg}">{esc(text)}</span>'


def sev_cell(sev: str) -> str:
    color = SEV.get(sev, MUTED)
    return f'<span class="ct-sevdot" style="background:{color}"></span>{esc(sev)}'


def status_chip(status: str) -> str:
    label, color, bg = STATUS.get(status, (status, MUTED, "#F1F3F4"))
    return chip(label, color, bg)


def heading(text: str, lead: str | None = None, level: int = 1) -> None:
    cls = "ct-h" if level == 1 else "ct-h2"
    st.markdown(f'<div class="{cls}">{esc(text)}</div>' + (f'<p class="ct-lead">{esc(lead)}</p>' if lead else ""),
                unsafe_allow_html=True)


def table(rows: list[dict], columns: list[tuple[str, str]], raw: set[str] = frozenset(),
          num: set[str] = frozenset(), row_style=None, empty: str = "Rien à afficher pour l'instant.",
          row_class=None) -> None:
    if not rows:
        st.markdown(f'<p class="ct-lead">{esc(empty)}</p>', unsafe_allow_html=True)
        return
    head = "".join(f"<th>{esc(label)}</th>" for _, label in columns)
    body = []
    for r in rows:
        style = row_style(r) if row_style else ""
        cells = []
        for i, (key, _) in enumerate(columns):
            value = r.get(key)
            content = ("" if value is None else str(value)) if key in raw else esc(value)
            cls = "num" if key in num else ""
            extra = f' class="sev" style="border-left-color:{style}"' if (i == 0 and style) else (f' class="{cls}"' if cls else "")
            cells.append(f"<td{extra}>{content}</td>")
        tr_cls = row_class(r) if row_class else ""
        body.append((f'<tr class="{tr_cls}">' if tr_cls else "<tr>") + "".join(cells) + "</tr>")
    st.markdown(f'<div class="ct-wrap"><table class="ct-table"><thead><tr>{head}</tr></thead>'
                f'<tbody>{"".join(body)}</tbody></table></div>', unsafe_allow_html=True)


def facts(pairs: list[tuple[str, str]]) -> None:
    rows = "".join(f'<tr><td class="k">{esc(k)}</td><td>{v}</td></tr>' for k, v in pairs)
    st.markdown(f'<div class="ct-wrap"><table class="ct-table"><tbody>{rows}</tbody></table></div>',
                unsafe_allow_html=True)


def parse_ts(text: str | None):
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def short_ts(text: str | None) -> str:
    t = parse_ts(text)
    return t.strftime("%d/%m %H:%M:%S") if t else ""


def beep() -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(16000)
        w.writeframes(b"".join(struct.pack("<h", int(9000 * math.sin(2 * math.pi * 880 * i / 16000)))
                               for i in range(4800)))
    return buf.getvalue()


@st.cache_data(ttl=20)
def llm_status(url: str) -> bool:
    try:
        return requests.get(f"{url}/api/tags", timeout=1).ok
    except requests.RequestException:
        return False


def kpis(incidents: list[dict]) -> dict:
    decided = [i for i in incidents if i["decided_at"]]
    durations = [(parse_ts(i["decided_at"]) - parse_ts(i["detected_at"])).total_seconds() for i in decided]
    week_ago = datetime.now(timezone.utc) - timedelta(days=7)
    approved = sum(1 for i in decided if i["decision"] == "approve")
    lat = [i["latency_ms"] for i in incidents if i["latency_ms"] is not None]
    return {
        "incidents": len(incidents),
        "pending": sum(1 for i in incidents if i["status"] == PENDING),
        "mttv": (sum(durations) / len(durations)) if durations else None,
        "quarantines": sum(1 for q in store.quarantined_accounts() if parse_ts(q["quarantined_at"]) >= week_ago),
        "approval": approved / len(decided) if decided else None,
        "latency": sum(lat) / len(lat) if lat else None,
    }


def incident_label(i: dict) -> str:
    return f"{ATTACK_FR.get(i['attack_type'], i['attack_type'])} · {i['entity']} · {i['severity']} · {i['incident_id']}"


def go_detail(incident_id: str) -> None:
    st.session_state["focus"] = incident_id
    st.session_state["view"] = VIEWS[1]




# --------------------------------------------------------------------------- interface hybride
# Coque « salle de contrôle » (rail + file d'incidents) et trois vues : Contrôle, Enquête, Analyse (+ Audit)
st.markdown("""
<style>
[data-testid="stMainBlockContainer"], .block-container { max-width:none !important; padding:1.2rem 1.4rem 2rem !important; }
/* Barre du haut */
.hx-top { display:flex; align-items:center; gap:16px; flex-wrap:wrap; padding:10px 18px; border:1px solid var(--line);
          border-radius:12px 12px 0 0; background:rgba(6,25,28,.92); }
/* Logo « radar cardiaque » : l'animation suit l'état de l'agent */
.ct-logo { flex:none; line-height:0; }
.ct-logo svg { width:40px; height:40px; overflow:visible; display:block; }
.ct-logo .ring { fill:none; stroke:var(--teal); stroke-width:7; stroke-linecap:round; }
.ct-logo .grid { fill:none; stroke:var(--mint); stroke-width:1.1; opacity:.3; }
.ct-logo .sweep { transform-origin:50px 50px; animation:lg-spin 4s linear infinite; }
.ct-logo .base { fill:none; stroke:#2A6A70; stroke-width:3.2; stroke-linejoin:round; stroke-linecap:round; }
.ct-logo .ecg { fill:none; stroke:var(--teal); stroke-width:4; stroke-linejoin:round; stroke-linecap:round;
                stroke-dasharray:22 110; filter:drop-shadow(0 0 3px #5EC8C0); animation:lg-ecg 2s linear infinite; }
.ct-logo .end { fill:var(--teal); transform-box:fill-box; transform-origin:center; transition:fill .5s; }
@keyframes lg-spin { to { transform:rotate(360deg); } }
@keyframes lg-ecg { from { stroke-dashoffset:132; } to { stroke-dashoffset:0; } }
@keyframes lg-breathe { 50% { transform:scale(1.35); opacity:.65; } }
@keyframes lg-glow { 0% { filter:none; } 40% { filter:drop-shadow(0 0 7px #6FD6CC); } 100% { filter:none; } }
.ct-logo.detect .ecg { stroke:#F87171; animation-duration:.75s; stroke-dasharray:38 94; filter:drop-shadow(0 0 3px #F87171); }
.ct-logo.detect .end { fill:#F87171; }
.ct-logo.detect .sweep { animation-duration:1.4s; }
.ct-logo.human .sweep { animation-play-state:paused; }
.ct-logo.human .ecg { animation:none; stroke-dasharray:none; stroke:var(--human); filter:none; }
.ct-logo.human .end { fill:var(--human); animation:lg-breathe 1.6s ease-in-out infinite; }
.ct-logo.sealed .ecg { animation:none; stroke-dasharray:none; }
.ct-logo.sealed .ring { animation:lg-glow 1.2s ease-out both; }
.ct-logo.still * { animation:none !important; }
.ct-logo.still .ecg { stroke-dasharray:none; }
.ct-logo.still .sweep, .ct-logo.still .grid { display:none; }
@media (prefers-reduced-motion: reduce) { .ct-logo * { animation:none !important; } .ct-logo .ecg { stroke-dasharray:none; } }
.hx-top h1 { font-family:var(--serif) !important; font-size:1.3rem !important; margin:0 !important; padding:0 !important; color:#fff !important; }
.hx-top h1 span { color:var(--muted); font-family:var(--sans); font-weight:400; font-size:.95rem; margin-left:8px; }
.hx-pill { display:inline-flex; align-items:center; gap:6px; padding:2px 10px; border-radius:999px; font-size:.78rem;
           font-weight:700; border:1px solid currentColor; white-space:nowrap; }
.hx-pill i { width:8px; height:8px; border-radius:50%; background:currentColor; }
.hx-pill.live i { animation:hx-pulse 1.4s infinite; }
@keyframes hx-pulse { 50% { opacity:.25; } }
.hx-prog { flex:1; min-width:140px; max-width:380px; margin-left:auto; display:flex; align-items:center; gap:10px;
           font-size:.78rem; color:var(--muted); white-space:nowrap; }
.hx-prog .bar { flex:1; height:6px; border-radius:3px; background:var(--pale); overflow:hidden; }
.hx-prog .bar i { display:block; height:100%; background:linear-gradient(90deg,var(--head),var(--teal)); transition:width .9s ease; }
.hx-clock { font-family:Consolas, monospace; color:var(--teal); font-size:.9rem; }
/* Rangée d'indicateurs */
.hx-kpis { display:grid; grid-template-columns:repeat(5,1fr); border:1px solid var(--line); border-top:0;
           border-radius:0 0 12px 12px; background:rgba(4,20,22,.85); margin-bottom:14px; }
.hx-kpi { padding:10px 18px; border-right:1px solid var(--line); min-width:0; }
.hx-kpi:last-child { border-right:0; }
.hx-kpi small { color:var(--muted); font-size:.8rem; display:block; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.hx-kpi b { font-family:var(--serif); font-size:1.6rem; color:#fff; font-variant-numeric:tabular-nums; white-space:nowrap; }
.hx-kpi s { color:var(--muted); font-family:var(--serif); font-size:.95rem; margin-right:6px; }
.hx-kpi em { font-style:normal; font-size:.8rem; margin-left:6px; color:#34D399; }
.hx-kpi.h b { color:var(--human); animation:ct-breathe 2.2s ease-in-out infinite; }
/* Rail de navigation */
.st-key-rail { gap:6px !important; }
.st-key-rail button { flex-direction:column; gap:2px; min-height:62px; padding:6px 2px !important; border-radius:10px !important;
                      border:1px solid transparent !important; background:transparent !important; color:var(--muted) !important;
                      font-size:.74rem !important; box-shadow:none !important; position:relative; }
.st-key-rail button p { font-size:.72rem !important; white-space:nowrap; }
.st-key-rail button span[data-has-shortcut] { display:flex; flex-direction:column; align-items:center; gap:3px; }
.st-key-rail button [data-testid="stIconMaterial"] { font-size:1.35rem !important; color:inherit !important; }
.st-key-rail button:hover { background:rgba(111,214,204,.07) !important; color:var(--ink) !important; }
.st-key-rail button[kind="primary"] { background:var(--pale) !important; color:var(--teal) !important;
                                      box-shadow:inset 3px 0 0 var(--teal) !important; }
/* File d'incidents */
.hx-ph { font-family:var(--serif); font-size:1rem; color:var(--teal); margin:2px 0 8px; display:flex;
         justify-content:space-between; align-items:baseline; gap:8px; }
.hx-ph small { font-family:var(--sans); color:var(--muted); font-weight:400; font-size:.8rem; }
.st-key-queue { gap:4px !important; max-height:calc(100vh - 230px); overflow-y:auto; padding-right:4px; }
.st-key-queue .stButton button { width:100%; justify-content:flex-start; text-align:left; border-radius:8px !important;
     border:1px solid var(--line) !important; background:rgba(6,25,28,.85) !important; color:var(--ink) !important;
     padding:8px 10px 8px 14px !important; min-height:0; box-shadow:none !important; font-weight:400 !important; }
.st-key-queue .stButton button p { font-size:.86rem !important; line-height:1.35; text-align:left; }
.st-key-queue .stButton button > div, .st-key-queue .stButton button span[data-has-shortcut], .st-key-queue .stButton button [data-testid="stMarkdownContainer"] { width:100%; justify-content:flex-start; text-align:left; }
.st-key-queue .stButton button:hover { background:rgba(111,214,204,.08) !important; border-color:var(--mint) !important; }
.st-key-queue .stButton button[kind="primary"] { background:var(--pale) !important; border-color:var(--teal) !important; }
.st-key-queue [data-testid="stMarkdownContainer"] code { color:var(--teal); background:transparent; padding:0; }
/* Cartes */
.hx-card { background:rgba(10,36,39,.86); border:1px solid var(--line); border-radius:14px; padding:14px 16px; margin-bottom:14px; }
.hx-card h4 { font-family:var(--serif) !important; font-size:1.02rem !important; color:var(--teal) !important; margin:0 0 4px !important; padding:0 !important; }
.hx-card p.s { margin:0 0 10px; color:var(--muted); font-size:.85rem; }
.hx-map svg { width:100%; height:auto; display:block; }
.hx-flow { fill:none; stroke-dasharray:6 6; animation:hx-dash 1.2s linear infinite; }
@keyframes hx-dash { to { stroke-dashoffset:-40; } }
.hx-pre { font-family:Consolas, monospace; font-size:.8rem; line-height:1.7; color:#8fb9b4;
           overflow:hidden; background:#020d0f; border-radius:8px; padding:8px 12px; }
.hx-pre div { white-space:nowrap; overflow:hidden; text-overflow:ellipsis; animation:ct-step .4s ease-out both; }
.hx-log .w { color:#FB923C; } .hx-log .c { color:#F87171; } .hx-log .t { color:var(--teal); }
.hx-peek dl { display:grid; grid-template-columns:auto 1fr; gap:5px 12px; margin:10px 0; font-size:.86rem; }
.hx-peek dt { color:var(--muted); } .hx-peek dd { margin:0; font-family:Consolas, monospace; font-size:.8rem; overflow-wrap:anywhere; }
.hx-peek .ttl { font-family:var(--serif); font-size:1.12rem; color:#fff; margin:8px 0 4px; }
.hx-why { background:rgba(0,81,87,.30); border-left:3px solid var(--mint); padding:8px 12px; font-size:.86rem; line-height:1.45; border-radius:4px; }
/* Dossier d'enquête */
.hx-crumb { color:var(--muted); font-size:.86rem; margin-bottom:4px; }
.hx-head { display:flex; gap:24px; align-items:flex-end; flex-wrap:wrap; margin:2px 0 16px; }
.hx-head h2 { font-family:var(--serif) !important; font-size:2rem !important; line-height:1.12 !important; margin:0 !important;
              padding:0 !important; color:#fff !important; max-width:26ch; }
.hx-head p { margin:6px 0 0; color:var(--muted); }
.hx-head .right { margin-left:auto; text-align:right; }
.hx-head .right code { font-family:Consolas, monospace; color:var(--teal); font-size:.92rem; background:transparent; }
.hx-sev { font-family:var(--serif); font-size:1.05rem; display:flex; gap:8px; align-items:center; justify-content:flex-end; margin-top:4px; }
.hx-sev i { width:9px; height:9px; border-radius:50%; background:currentColor; }
.hx-chain { display:grid; grid-template-columns:repeat(7,1fr); margin:0 0 20px; }
.hx-step { position:relative; padding:14px 10px 0 0; font-size:.84rem; color:var(--muted); min-width:0;
           animation:ct-step .45s ease-out both; }
.hx-step::before { content:""; position:absolute; top:0; left:0; right:0; height:4px; background:var(--line); }
.hx-step.done::before { background:var(--teal); }
.hx-step.now::before { background:linear-gradient(90deg,var(--teal),var(--human)); }
.hx-step.skip::before { background:repeating-linear-gradient(90deg,var(--line) 0 6px,transparent 6px 10px); }
.hx-step b { display:block; color:var(--ink); font-size:.9rem; margin-bottom:2px; }
.hx-step.done b { color:var(--teal); } .hx-step.now b { color:var(--human); }
.hx-step small { font-family:Consolas, monospace; font-size:.72rem; display:block; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.hx-expl { font-size:1rem; line-height:1.6; }
.hx-checks { display:flex; flex-wrap:wrap; gap:8px; margin:12px 0 2px; }
.hx-checks span { font-size:.78rem; color:#34D399; border:1px solid rgba(52,211,153,.4); border-radius:6px; padding:3px 8px; }
.hx-checks span.no { color:var(--muted); border-color:var(--line); }
.hx-pos { position:relative; height:44px; margin:10px 0 24px; border-radius:8px; border:1px solid var(--line);
          background:linear-gradient(90deg,rgba(248,113,113,.28),rgba(248,113,113,.05) 46%,rgba(94,200,192,.08) 54%,rgba(94,200,192,.22)); }
.hx-pos .th { position:absolute; top:-4px; bottom:-4px; left:50%; border-left:2px dashed var(--ink); }
.hx-pos .me { position:absolute; top:50%; width:14px; height:14px; margin:-7px 0 0 -7px; border-radius:50%;
              background:var(--human); box-shadow:0 0 0 4px rgba(245,165,36,.25); animation:hx-slide 1s cubic-bezier(.2,.7,.2,1) both; }
@keyframes hx-slide { from { left:50%; } }
.hx-pos .lab { position:absolute; bottom:-20px; font-size:.74rem; color:var(--muted); white-space:nowrap; }
.hx-dec { border:1px solid rgba(245,165,36,.45); border-radius:14px; padding:2px 4px 0;
          background:linear-gradient(180deg,rgba(245,165,36,.08),transparent); }
.hx-dec h4 { color:var(--human) !important; }
/* Analyse */
.hx-stat { background:rgba(10,36,39,.86); border:1px solid var(--line); border-radius:14px; padding:12px 16px; margin-bottom:12px; }
.hx-stat small { color:var(--muted); font-size:.82rem; }
.hx-stat .ba { display:flex; align-items:baseline; gap:4px 10px; margin-top:4px; flex-wrap:wrap; }
.hx-stat .ba > * { white-space:nowrap; }
.hx-stat .ba s { color:var(--muted); font-family:var(--serif); font-size:1.05rem; }
.hx-stat .ba b { font-family:var(--serif); font-size:1.85rem; color:#fff; }
.hx-stat .ba em { font-style:normal; color:#34D399; font-size:.85rem; margin-left:auto; }
.hx-legend { display:flex; gap:16px; font-size:.8rem; color:var(--muted); margin-top:6px; flex-wrap:wrap; }
.hx-legend i { display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:5px; vertical-align:-1px; }
.hx-hm { display:grid; grid-template-columns:120px repeat(24,1fr); gap:3px; font-size:.72rem; color:var(--muted); align-items:center; }
.hx-hm b { font-weight:400; text-align:right; padding-right:6px; white-space:nowrap; }
.hx-hm span { aspect-ratio:1; border-radius:3px; }
.hx-hm .hh { text-align:center; aspect-ratio:auto; }
.hx-top5 { list-style:none; margin:0; padding:0; }
.hx-top5 li { display:grid; grid-template-columns:minmax(110px,150px) 1fr 44px; gap:10px; align-items:center; padding:7px 0;
              font-size:.86rem; border-top:1px solid var(--line); }
.hx-top5 code { font-family:Consolas, monospace; color:var(--ink); background:transparent; overflow:hidden; text-overflow:ellipsis; }
.hx-top5 .bar { height:8px; border-radius:4px; background:var(--pale); overflow:hidden; }
.hx-top5 .bar i { display:block; height:100%; border-radius:4px; transform-origin:left; animation:ct-grow 1s cubic-bezier(.2,.7,.2,1) both; }
.hx-top5 b { text-align:right; font-family:Consolas, monospace; font-weight:400; }
@media (max-width: 1000px) {
  .hx-kpis { grid-template-columns:repeat(2,1fr); }
  .hx-chain { grid-template-columns:repeat(2,1fr); row-gap:14px; }
  .hx-head h2 { font-size:1.6rem !important; }
  .st-key-queue { max-height:320px; }
}
@media (prefers-reduced-motion: reduce) { .hx-flow, .hx-pill.live i, .hx-pos .me { animation:none !important; } }
</style>
""", unsafe_allow_html=True)

NAV_KEYS = {"Contrôle": "ctl", "Enquête": "enq", "Analyse": "obs", "Audit": "aud"}
LOGO_STATES = {"idle": "en veille", "detect": "nouvel incident détecté", "human": "validation humaine en attente",
               "sealed": "journal d'audit vérifié"}


def logo_svg(state: str = "idle", still: bool = False) -> str:
    """Logo « radar cardiaque » (piste 11) : anneau radar en C traversé par un pouls."""
    label = f"CyberTron, {LOGO_STATES.get(state, 'en veille')}"
    return (f'<span class="ct-logo {state}{" still" if still else ""}" role="img" aria-label="{esc(label)}" title="{esc(label)}">'
            '<svg viewBox="0 0 100 100"><defs><linearGradient id="lgsw" x1="0" y1="0" x2="1" y2="0">'
            '<stop offset="0" stop-color="#6FD6CC" stop-opacity="0"/><stop offset="1" stop-color="#6FD6CC" stop-opacity=".35"/>'
            '</linearGradient></defs>'
            '<circle class="grid" cx="50" cy="50" r="26"/>'
            '<g class="sweep"><path d="M50 50 L50 12 A38 38 0 0 1 76.9 23.1 Z" fill="url(#lgsw)"/></g>'
            '<path class="ring" d="M83 33 A38 38 0 1 0 83 67"/>'
            '<path class="base" d="M20 52 H36 L42 36 L50 68 L56 44 L60 52 H86"/>'
            '<path class="ecg" d="M20 52 H36 L42 36 L50 68 L56 44 L60 52 H86"/>'
            '<circle class="end" cx="86" cy="52" r="4.8"/></svg></span>')


SEV_RANK = {"Critique": 0, "Élevé": 1, "Moyen": 2, "Faible": 3}
VIEW_ICONS = {"Contrôle": ":material/radar:", "Enquête": ":material/fact_check:", "Analyse": ":material/insights:",
              "Audit": ":material/link:"}
VIEW_TITLES = {"Contrôle": "Salle de contrôle", "Enquête": "Dossier d'enquête", "Analyse": "Analyse et adaptation",
               "Audit": "Journal d'audit"}

# --------------------------------------------------------------------------- état et liens directs
st.session_state.setdefault("view", VIEWS[0])
# ?view=1 à 5 (anciennes vues : 1 alertes, 2-3 détail et validation, 4 adaptation, 5 audit), ?inc=ID, ?verify=1
if not st.session_state.get("_qp_done"):
    st.session_state["_qp_done"] = True
    try:
        n = int(st.query_params.get("view", "0"))
        if n in {1: 0, 2: 1, 3: 1, 4: 2, 5: 3}:
            st.session_state["view"] = VIEWS[{1: 0, 2: 1, 3: 1, 4: 2, 5: 3}[n]]
    except ValueError:
        pass
    if st.query_params.get("inc"):
        st.session_state["focus"] = st.query_params.get("inc")
    if st.query_params.get("verify") == "1":
        st.session_state["integrity"] = {**store.verify_audit(), "at": datetime.now().timestamp()}
if st.session_state.get("view") not in VIEWS:
    st.session_state["view"] = VIEWS[0]
st.session_state.setdefault("analyst", "")


def set_view(v: str) -> None:
    st.session_state["view"] = v


def open_incident(incident_id: str) -> None:
    st.session_state["focus"] = incident_id
    st.session_state["view"] = "Enquête"


# --------------------------------------------------------------------------- barre latérale : réglages
with st.sidebar:
    st.markdown('<div class="ct-side-name" style="display:flex;align-items:center;gap:10px">' + logo_svg("idle", still=True)
                + 'CyberTron</div>'
                '<div class="ct-side-sub">Supervision SOC du laboratoire. '
                + ("Mode réel : blocages et verrouillages exécutés sur les machines du labo."
                   if agent.responder else "Aucune action réelle n\'est exécutée.") + '</div>',
                unsafe_allow_html=True)
    st.markdown('<div class="ct-side-h">Analyste</div>', unsafe_allow_html=True)
    # Connexion obligatoire pour signer une décision : l'identité vient d'un compte, pas d'un champ libre
    if st.session_state.get("analyst"):
        st.markdown(f'<div class="ct-status-line">Connecté : <b>{esc(st.session_state["analyst"])}</b>. '
                    'Vos décisions sont signées de ce nom.</div>', unsafe_allow_html=True)
        if st.button("Se déconnecter", use_container_width=True):
            auth.record_logout(store, st.session_state["analyst"])
            st.session_state["analyst"] = ""
            st.rerun()
    elif not auth.list_analysts(cfg):
        st.markdown('<div class="ct-status-line">Aucun compte analyste. Créez-en un dans un terminal :<br>'
                    '<code>python -m cybertron add-analyst analyste.n1</code></div>', unsafe_allow_html=True)
    else:
        with st.form("login", clear_on_submit=True, border=False):
            login_name = st.text_input("Identifiant", placeholder="ex. analyste.n1")
            login_pw = st.text_input("Mot de passe", type="password")
            if st.form_submit_button("Se connecter", use_container_width=True):
                try:
                    who = auth.authenticate(cfg, login_name, login_pw, store)
                except PermissionError as exc:
                    st.error(str(exc))
                else:
                    if who:
                        st.session_state["analyst"] = who
                        st.rerun()
                    else:
                        st.error("Identifiant ou mot de passe incorrect.")

    st.markdown('<div class="ct-side-h">Flux simulé</div>', unsafe_allow_html=True)
    total = len(agent.stream_lines)
    st.toggle("Lecture en direct", key="live", disabled=agent.stream_pos >= total,
              help="La journée simulée défile toute seule : les attaques arrivent en temps réel.")
    st.select_slider("Vitesse", options=["Lente", "Normale", "Rapide"], value="Normale", key="speed")
    batch = st.select_slider("Taille du lot manuel", options=[100, 500, 2000, 5000], value=500)
    c1, c2 = st.columns(2)
    if c1.button("Ingérer un lot", use_container_width=True, disabled=agent.stream_pos >= total):
        lines = agent.stream_lines[agent.stream_pos: agent.stream_pos + batch]
        agent.stream_pos += len(lines)
        agent.ingest_lines(lines)
        st.rerun()
    if c2.button("Tout ingérer", use_container_width=True, disabled=agent.stream_pos >= total):
        with st.spinner("Ingestion de la journée simulée…"):
            agent.ingest_lines(agent.stream_lines[agent.stream_pos:])
        agent.stream_pos = total
        st.rerun()

    # Injection d'attaque à la demande (démonstration, tests) : réservée à l'analyste connecté et
    # scellée dans le journal d'audit. Scénarios : config/scenarios.yaml ; adresses du laboratoire seulement.
    if st.session_state.get("analyst"):
        st.markdown('<div class="ct-side-h">Injecter une attaque</div>', unsafe_allow_html=True)
        try:
            scen_book = scenarios_from_config(cfg)
        except ScenarioError as exc:
            st.error(str(exc))
        else:
            with st.form("inject", border=False):
                scen = st.selectbox("Scénario", list(scen_book.scenarios),
                                    format_func=lambda n: scen_book.scenarios[n]["label"])
                inj_ip = st.text_input("IP source (facultatif)", placeholder="ex. 198.51.100.77",
                                       help="Plages de documentation (RFC 5737) ou réseau du labo 10.0.0.0/8.")
                inj_user = st.text_input("Compte (facultatif)", placeholder="ex. alice")
                inj_level = st.select_slider("Intensité", options=[0.5, 1.0, 2.0, 3.0, 5.0], value=1.0,
                                             format_func=lambda x: f"× {x:g}")
                if st.form_submit_button("Injecter", use_container_width=True):
                    start = None
                    if agent.stream_pos:       # juste après le dernier journal ingéré : l'attaque s'inscrit dans la journée
                        try:
                            last = json.loads(agent.stream_lines[agent.stream_pos - 1])["timestamp"]
                            start = datetime.fromisoformat(last.replace("Z", "+00:00")) + timedelta(seconds=30)
                        except (ValueError, KeyError, TypeError):
                            start = None
                    try:
                        events = scen_book.generate(scen, ip=inj_ip.strip() or None, user=inj_user.strip() or None,
                                                    intensity=inj_level, start=start)
                    except ScenarioError as exc:
                        st.error(str(exc))
                    else:
                        res = inject(agent, [json.dumps(e) for e in events], st.session_state["analyst"],
                                     f"scénario {scen} (tableau de bord)")
                        st.session_state["inject_msg"] = (f"{res['lines']} événement(s) injecté(s), "
                                                          f"{len(set(res['incidents']))} incident(s) ouvert(s).")
                        if res["incidents"]:
                            st.session_state["last_detect"] = time.time()
                        st.rerun()
            if st.session_state.get("inject_msg"):
                st.markdown(f'<div class="ct-status-line">{esc(st.session_state.pop("inject_msg"))}</div>',
                            unsafe_allow_html=True)

        # Démonstration DVWA : lignes Apache identiques à celles de distant.log, rejouées dans l'agent (même
        # parseur, signatures, ML, matrice de décision, playbook, explication et audit).
        st.markdown('<div class="ct-side-h">Démo DVWA (journaux Apache)</div>', unsafe_allow_html=True)
        with st.form("inject_dvwa", border=False):
            dv = st.selectbox("Attaque", list(dvwa.DEMOS), format_func=dvwa.DEMOS.get)
            dv_ip = st.text_input("IP de l'attaquant", value=dvwa.ATTACKER,
                                  help="Réseau du laboratoire seulement (lab.networks).")
            if agent.responder:
                st.markdown('<div class="ct-status-line">Mode réel : un blocage automatique sera exécuté sur la '
                            'machine protégée (liste blanche respectée, annulable).</div>', unsafe_allow_html=True)
            if st.form_submit_button("Lancer la démo", use_container_width=True):
                try:
                    lines = dvwa.demo_lines(dv, ip=dv_ip.strip() or dvwa.ATTACKER)
                    res = inject(agent, lines, st.session_state["analyst"], f"démo DVWA {dv} (tableau de bord)",
                                 networks=lab_networks(cfg))
                except (ValueError, ScenarioError) as exc:
                    st.error(str(exc))
                else:
                    msg = (f"{res['lines']} requête(s) rejouée(s), {len(set(res['incidents']))} incident(s) ouvert(s)"
                           + (f", {len(res['refused'])} refusée(s) (IP hors labo)" if res["refused"] else "") + ".")
                    if not res["incidents"] and not res["refused"]:
                        msg += " Rien de nouveau : un incident du même type est déjà ouvert pour cette IP."
                    web_model = bool(agent.detector and "http" in agent.detector.models)
                    if dv in ("demo", "scan", "lfi", "atypique") and not web_model:
                        msg += (" Modèle web non entraîné : les attaques inconnues ne peuvent pas être vues "
                                "(ecouter --collecter, puis train --depuis-reels, puis relancer le tableau de bord).")
                    st.session_state["dvwa_msg"] = msg
                    if res["incidents"]:
                        st.session_state["last_detect"] = time.time()
                        st.session_state["focus"] = res["incidents"][0]
                    st.rerun()
        if st.session_state.get("dvwa_msg"):
            st.markdown(f'<div class="ct-status-line">{esc(st.session_state.pop("dvwa_msg"))}</div>',
                        unsafe_allow_html=True)

    st.markdown('<div class="ct-side-h">État du système</div>', unsafe_allow_html=True)
    llm_ok = llm_status(cfg["llm"]["url"])
    model = f"{agent.detector.label} v{agent.detector.version}" if agent.detector else "non entraîné"
    _reg = read_registry(cfg["paths"]["models_dir"])
    if _reg and _reg[-1].get("status") == "rejeté":
        model += f" (v{_reg[-1]['version']} rejetée)"
    st.markdown(
        f'<div class="ct-status-line">Explications : {"LLM local (Ollama)" if llm_ok else "modèles de phrases (Ollama absent)"}</div>'
        f'<div class="ct-status-line">Modèle : {esc(model)}</div>'
        + (f'<div class="ct-status-line">Lignes rejetées par le parseur : {agent.parse_stats.rejected}</div>'
           if agent.parse_stats.rejected else ""), unsafe_allow_html=True)

    # Point 10 : mode de réponse, connecteur de journaux réels, annulation des actions réelles
    st.markdown(f'<div class="ct-status-line">Réponses : '
                f'{esc(agent.responder.describe() if agent.responder else "simulées (response.mode: simulated)")}</div>',
                unsafe_allow_html=True)
    conn_st = read_status(cfg)
    if conn_st is None:
        conn_lines = ["Connecteur : jamais lancé (python -m cybertron ecouter)"]
    else:
        conn_lines = [f"Connecteur : {conn_st.get('mode', '?')}, état du {short_ts(conn_st.get('updated_at'))}"]
        for src in conn_st.get("sources", []):
            if not src.get("enabled", True):
                conn_lines.append(f"{src['name']} : désactivée")
            else:
                conn_lines.append(f"{src['name']} : {'présent' if src.get('exists') else 'fichier absent'}, "
                                  f"{src.get('events', 0)} événement(s), {src.get('rejected', 0)} rejetée(s)")
    st.markdown("".join(f'<div class="ct-status-line">{esc(t)}</div>' for t in conn_lines), unsafe_allow_html=True)
    # Les incidents ouverts par « ecouter » (autre processus, même base) apparaissent sans recharger la page
    following = bool(conn_st and conn_st.get("mode") == "suivi en continu")
    st.toggle("Suivre les nouvelles alertes", key="autorefresh", value=following,
              help="Actualise la file d'incidents toutes les 5 s. Activé tout seul quand "
                   "« python -m cybertron ecouter --suivre » tourne.")
    undoable = [a for a in store.real_actions() if a["status"] in ("executed", "dry_run")]
    if undoable:
        st.markdown('<div class="ct-side-h">Actions réelles en place</div>', unsafe_allow_html=True)
        st.dataframe([{"Action": a["action_id"], "Type": "blocage IP" if a["kind"] == "block_ip" else "verrouillage",
                       "Cible": a["target"], "Machine": a["host"],
                       "Statut": "à blanc" if a["status"] == "dry_run" else "exécutée"} for a in undoable],
                     hide_index=True, use_container_width=True)
        if st.session_state.get("analyst"):
            chosen = st.selectbox("Action à annuler", [a["action_id"] for a in undoable],
                                  format_func=lambda x: next(f"{a['action_id']} ({a['target']})"
                                                             for a in undoable if a["action_id"] == x))
            if st.button("Annuler l'action", use_container_width=True):
                try:
                    res = agent.rollback_action(chosen, st.session_state["analyst"])
                except (KeyError, ValueError) as exc:
                    st.error(str(exc))
                else:
                    st.session_state["rollback_msg"] = res["text"]
                    st.rerun()
        else:
            st.markdown('<div class="ct-status-line">Connectez-vous pour annuler une action.</div>',
                        unsafe_allow_html=True)
    if st.session_state.get("rollback_msg"):
        st.markdown(f'<div class="ct-status-line">{esc(st.session_state.pop("rollback_msg"))}</div>',
                    unsafe_allow_html=True)

LIVE_STEP = {"Lente": 60, "Normale": 160, "Rapide": 450}  # journaux ingérés par tic d'1,5 s


def fmt_mttv(seconds):
    if seconds is None:
        return "–"
    return f"{seconds / 60:.1f} min" if seconds >= 60 else f"{seconds:.0f} s"


def counter(key: str, value: int) -> str:
    """Nombre qui défile de sa valeur précédente à la nouvelle (CSS @property)."""
    prev = st.session_state.get(f"kpi_{key}", 0)
    st.session_state[f"kpi_{key}"] = value
    if prev == value:
        return esc(value)
    return f'<span class="ct-count" style="--from:{prev};--to:{value}" aria-label="{value}"></span>'


def pct(x) -> str:
    if x is None:
        return "–"
    return (f"{100 * x:.2f} %" if 0 < x < 0.1 else f"{100 * x:.1f} %".replace(".0 %", " %")).replace(".", ",")


def before_after() -> tuple[dict, dict] | None:
    evals = store.evaluations()
    if not evals:
        return None
    first = next((e["metrics"] for e in evals if e["name"] == "avant réentraînement"), evals[0]["metrics"])
    # les mesures du scénario « nouvelles attaques » portent sur une autre journée : pas dans les indicateurs
    usual = [e for e in evals if "nouvelles attaques" not in e["name"]] or evals
    return first, usual[-1]["metrics"]


def target_of(i: dict) -> str:
    """Ce que l'incident vise, lu dans le journal d'origine."""
    raw = i.get("raw_log") or {}
    if raw.get("dst_ip"):
        return f"{raw['dst_ip']}:{raw.get('dst_port', '')}".rstrip(":")
    if raw.get("type") == "privilege":
        return f"niveau {raw.get('required_level', '?')}"
    if raw.get("user"):
        return f"compte {raw['user']}"
    return ATTACK_FR.get(i["attack_type"], i["attack_type"])


def score_of(i: dict) -> dict:
    det = store.audit_records(record_type="detection", incident_id=i["incident_id"])
    return det[0]["detection_metadata"] if det else {}


def log_line(raw: dict) -> tuple[str, str]:
    """Ligne de journal compacte : (classe CSS, texte)."""
    ts = (raw.get("timestamp") or "")[11:19]
    t = raw.get("type")
    if t == "auth":
        cls = "w" if raw.get("status") == "failure" else ""
        return cls, f"{ts}  auth   {raw.get('status', '?'):<8} user={raw.get('user')} src={raw.get('src_ip')}"
    if t == "privilege":
        cls = "c" if not raw.get("granted", True) else ""
        return cls, f"{ts}  priv   {'refusé' if not raw.get('granted', True) else 'accordé':<8} {raw.get('user')} « {raw.get('command')} »"
    if t == "network":
        return "", (f"{ts}  net    {raw.get('src_ip')} → {raw.get('dst_ip')}:{raw.get('dst_port')} "
                    f"{raw.get('bytes_out', 0):,} o".replace(",", " "))
    return "", f"{ts}  {json.dumps(raw, ensure_ascii=False)[:110]}"


def flow_map(incs: list[dict]) -> str:
    """Carte des flux : entités suspectes (gauche) vers ce qu'elles visent (droite)."""
    recent = incs[:8]
    if not recent:
        return '<p class="s">Aucun flux suspect pour l\'instant.</p>'
    srcs = list(dict.fromkeys(i["entity"] for i in recent))[:6]
    dsts = list(dict.fromkeys(target_of(i) for i in recent))[:5]
    sy = lambda n: 60 + n * (300 / max(1, len(srcs) - 1 or 1)) if len(srcs) > 1 else 210  # noqa: E731
    dy = lambda n: 70 + n * (280 / max(1, len(dsts) - 1 or 1)) if len(dsts) > 1 else 210  # noqa: E731
    parts = ['<svg viewBox="0 0 800 420" role="img" aria-label="Carte des flux suspects">'
             '<defs><pattern id="hxg" width="40" height="40" patternUnits="userSpaceOnUse">'
             '<path d="M40 0H0V40" fill="none" stroke="#0f3a40"/></pattern></defs>'
             '<rect width="800" height="420" fill="url(#hxg)" opacity=".6"/>'
             '<text x="40" y="28" fill="#8DB2AE" font-size="16">Entités suspectes</text>'
             '<text x="570" y="28" fill="#8DB2AE" font-size="16">Ce qu\'elles visent</text>']
    for i in recent:
        if i["entity"] not in srcs or target_of(i) not in dsts:
            continue
        s, d = srcs.index(i["entity"]), dsts.index(target_of(i))
        color = HUMAN if i["status"] == PENDING else SEV.get(i["severity"], MUTED)
        w = 1.2 + min(3.0, math.log10(1 + i["event_count"]))
        parts.append(f'<path class="hx-flow" d="M210 {sy(s):.0f} C 400 {sy(s):.0f}, 420 {dy(d):.0f}, 580 {dy(d):.0f}" '
                     f'stroke="{color}" stroke-width="{w:.1f}" opacity=".85" style="animation-duration:{1.8 - w * .2:.2f}s"/>')
    for n, e in enumerate(srcs):
        inc = next(i for i in recent if i["entity"] == e)
        color = HUMAN if inc["status"] == PENDING else SEV.get(inc["severity"], MUTED)
        parts.append(f'<circle cx="200" cy="{sy(n):.0f}" r="8" fill="{color}"/>'
                     f'<text x="186" y="{sy(n) + 6:.0f}" fill="#D6ECE9" font-size="17" text-anchor="end" '
                     f'font-family="Consolas, monospace">{esc(e)}</text>')
    for n, d in enumerate(dsts):
        parts.append(f'<rect x="570" y="{dy(n) - 20:.0f}" width="210" height="40" rx="8" fill="#0F2F33" stroke="#1C4A50"/>'
                     f'<text x="675" y="{dy(n) + 6:.0f}" fill="#D6ECE9" font-size="16" text-anchor="middle" '
                     f'font-family="Consolas, monospace">{esc(d[:22])}</text>')
    return "".join(parts) + "</svg>"


def day_timeline(incs: list[dict]) -> str:
    """Chronologie de la journée : une ligne par type d'attaque, un point par incident."""
    types = list(ATTACK_FR)
    W, L, top, row = 760, 150, 18, 58
    H = top + row * len(types) + 30
    parts = [f'<svg viewBox="0 0 {W} {H}" style="width:100%;height:auto" role="img" aria-label="Incidents de la journée">']
    for h in range(0, 25, 3):
        x = L + h / 24 * (W - L - 10)
        parts.append(f'<line x1="{x:.0f}" x2="{x:.0f}" y1="{top - 6}" y2="{H - 26}" stroke="#0f3a40"/>'
                     f'<text x="{x:.0f}" y="{H - 8}" fill="#8DB2AE" font-size="13" text-anchor="middle">{h} h</text>')
    for r, t in enumerate(types):
        y = top + row * r + row / 2
        parts.append(f'<line x1="{L}" x2="{W - 10}" y1="{y:.0f}" y2="{y:.0f}" stroke="#1C4A50" stroke-dasharray="3 5"/>'
                     f'<text x="{L - 12}" y="{y + 4:.0f}" fill="#D6ECE9" font-size="15" text-anchor="end">{esc(ATTACK_FR[t])}</text>')
        for i in incs:
            if i["attack_type"] != t or not i["first_event_ts"]:
                continue
            ts = parse_ts(i["first_event_ts"])
            x = L + (ts.hour + ts.minute / 60) / 24 * (W - L - 10)
            color = HUMAN if i["status"] == PENDING else SEV.get(i["severity"], MUTED)
            rad = 5 + min(9, 2.2 * math.log10(1 + i["event_count"]))
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.0f}" r="{rad:.1f}" fill="{color}" fill-opacity=".8" stroke="#041416" '
                         f'stroke-width="2"><title>{esc(i["incident_id"])} · {esc(i["entity"])} · '
                         f'{ts:%H:%M} · {i["event_count"]} événements</title></circle>')
    return "".join(parts) + "</svg>"


def heatmap(incs: list[dict]) -> str:
    cells = {(t, h): 0 for t in ATTACK_FR for h in range(24)}
    for i in incs:
        if i["first_event_ts"]:
            cells[(i["attack_type"], parse_ts(i["first_event_ts"]).hour)] += 1
    peak = max(cells.values()) or 1
    out = ['<div class="hx-hm"><b></b>'] + [f'<span class="hh">{h if h % 3 == 0 else ""}</span>' for h in range(24)]
    for t, label in ATTACK_FR.items():
        out.append(f"<b>{esc(label)}</b>")
        for h in range(24):
            v = cells[(t, h)] / peak
            out.append(f'<span title="{esc(label)}, {h} h : {cells[(t, h)]} incident(s)" '
                       f'style="background:rgba(111,214,204,{0.06 + 0.9 * v:.2f})"></span>')
    return "".join(out) + "</div>"


def checks(i: dict) -> str:
    """Faits de l'explication retrouvés dans les données de l'incident (garde-fou anti-invention)."""
    text = i["explanation"] or ""
    items = [(f"entité {i['entity']}", i["entity"] in text)]
    for name, v in (i["key_vars"] or {}).items():
        if name == "user" or v.get("value") is None:
            continue
        items.append((f"{FEATURE_LABELS.get(name, name)} = {v['value']}", str(v["value"]) in text))
    return '<div class="hx-checks">' + "".join(
        f'<span class="{"" if ok else "no"}">{"✓" if ok else "·"} {esc(lbl)}</span>' for lbl, ok in items[:5]) + "</div>"


def position_gauge(md: dict) -> str:
    score, thr = md.get("score"), md.get("threshold")
    if score is None or thr is None or thr == 0:
        return ""
    ratio = abs(score / thr) if score < 0 else 0.0
    left = 50 - min(46, 16 * math.log10(1 + ratio)) if score < thr else 50 + min(46, 20 * abs(score - thr) / abs(thr))
    return (f'<div class="hx-pos"><span class="th"></span><span class="me" style="left:{left:.1f}%" '
            f'title="score {score}"></span><span class="lab" style="left:0">anormal</span>'
            f'<span class="lab" style="left:50%;transform:translateX(-50%)">seuil {esc(thr)}</span>'
            f'<span class="lab" style="right:0">normal</span></div>')


def chain_steps(i: dict, md: dict) -> str:
    pb = agent.playbooks.playbooks.get(i["playbook"], {})
    human = pb.get("requires_human")
    if i["status"] == PENDING:
        hv = ("now", "Validation humaine", "en attente")
    elif i["decided_by"]:
        hv = ("done", "Validation humaine", f"{i['decision']} · {i['decided_by']}")
    else:
        hv = ("skip", "Validation humaine", "non requise" if not human else "—")
    audit = store.audit_records(record_type="detection", incident_id=i["incident_id"])
    steps = [
        ("done", "Journal reçu", (i["first_event_ts"] or "")[11:23]),
        ("done", "Détection", i["trigger"]),
        ("done", "Score ML" if md.get("score") is not None else "Signature",
         f"{md['score']}" if md.get("score") is not None else "règle"),
        ("done", "Explication", "LLM local" if i["explanation_mode"] == "llm" else "modèles de phrases"),
        ("done", "Playbook", i["playbook"]),
        hv,
        ("done" if audit and i["status"] != PENDING else ("" if i["status"] == PENDING else "done"), "Audit",
         f"scellé n° {audit[0]['seq']}" if audit else "—"),
    ]
    return '<div class="hx-chain" aria-label="Chaîne de traitement">' + "".join(
        f'<div class="hx-step {c}" style="animation-delay:{n * 0.08:.2f}s"><b>{esc(t)}</b><small>{esc(s)}</small></div>'
        for n, (c, t, s) in enumerate(steps)) + "</div>"


def headline(i: dict) -> str:
    raw = i.get("raw_log") or {}
    if i["attack_type"] == "privilege_abuse":
        return f"Le compte {i['entity']} a tenté d'obtenir des droits {raw.get('required_level', 'élevés')}"
    if i["attack_type"] == "brute_force":
        user = (i["key_vars"] or {}).get("user", {}).get("value") or raw.get("user")
        return f"{i['entity']} essaie de deviner des mots de passe" + (f", dont celui de {user}" if user else "")
    if i["attack_type"] == "abnormal_traffic":
        return f"{i['entity']} a un trafic réseau inhabituel vers {target_of(i)}"
    return f"{ATTACK_FR.get(i['attack_type'])} sur {i['entity']}"


# --------------------------------------------------------------------------- zone principale
def main_area() -> None:
  live = st.session_state.get("live") and agent.stream_pos < len(agent.stream_lines)
  new_ids: set[str] = set()
  if live:
      lines = agent.stream_lines[agent.stream_pos: agent.stream_pos + LIVE_STEP[st.session_state.get("speed", "Normale")]]
      agent.stream_pos += len(lines)
      created = agent.ingest_lines(lines)
      new_ids = {i["incident_id"] for i in created}
      for inc in created[:3]:
          st.toast(f"{ATTACK_FR.get(inc['attack_type'])} sur {inc['entity']} : {inc['severity']}",
                   icon="🚨" if inc["severity"] == "Critique" else "⚠️")
  st.session_state["new_ids"] = new_ids
  if new_ids:
      st.session_state["last_detect"] = time.time()
  incidents = store.list_incidents()
  k = kpis(incidents)
  view = st.session_state["view"]
  total = len(agent.stream_lines)

  # ---- état de l'agent, porté par le logo : détection récente > validation en attente > audit vérifié > veille
  integ = st.session_state.get("integrity") or {}
  if time.time() - st.session_state.get("last_detect", 0) < 6:
      agent_state = "detect"
  elif k["pending"]:
      agent_state = "human"
  elif integ.get("ok") and time.time() - integ.get("at", 0) < 8:
      agent_state = "sealed"
  else:
      agent_state = "idle"

  # ---- barre du haut
  pct_flow = 100 * agent.stream_pos / total if total else 0
  last_ts = ""
  if 0 < agent.stream_pos <= total:
      try:
          last_ts = json.loads(agent.stream_lines[agent.stream_pos - 1]).get("timestamp", "")[11:19]
      except (ValueError, AttributeError):
          last_ts = ""
  status_pill = ('<span class="hx-pill live" style="color:#34D399"><i></i>En direct · '
                 f'{LIVE_STEP[st.session_state.get("speed", "Normale")]} journaux par tic</span>') if live else \
      '<span class="hx-pill" style="color:var(--muted)"><i></i>En pause</span>'
  prog = (f'<div class="hx-prog"><span>Journée simulée</span><div class="bar"><i style="width:{pct_flow:.1f}%"></i></div>'
          f'<span>{pct_flow:.0f} %</span></div>') if agent.stream_pos else '<div class="hx-prog"></div>'
  st.markdown(
      f'<div class="hx-top" role="banner">{logo_svg(agent_state)}<h1>CyberTron<span>{esc(VIEW_TITLES[view])}</span></h1>'
      f'{status_pill}{prog}<span class="hx-clock">{esc(last_ts)}</span></div>', unsafe_allow_html=True)

  # ---- indicateurs
  ba = before_after()
  if ba:
      first, last = ba
      prec = (f'<s>{pct(first.get("precision"))}</s>' if first.get("precision") != last.get("precision") else "") \
          + f'<b>{pct(last.get("precision"))}</b>'
      fpr = (f'<s>{pct(first.get("false_positive_rate"))}</s>'
             if first.get("false_positive_rate") != last.get("false_positive_rate") else "") \
          + f'<b>{pct(last.get("false_positive_rate"))}</b>'
      rec = f'<b>{pct(last.get("recall"))}</b>'
  else:
      prec = fpr = rec = "<b>–</b>"
  lat = f'<em>{k["latency"]:.0f} ms</em>' if k["latency"] is not None else ""
  st.markdown(
      '<div class="hx-kpis">'
      f'<div class="hx-kpi"><small>Incidents ouverts</small><b>{counter("inc", k["incidents"])}</b></div>'
      f'<div class="hx-kpi{" h" if k["pending"] else ""}"><small>À valider par un humain</small>'
      f'<b>{counter("pend", k["pending"])}</b></div>'
      f'<div class="hx-kpi"><small>Précision (journée de test)</small>{prec}</div>'
      f'<div class="hx-kpi"><small>Faux positifs</small>{fpr}</div>'
      f'<div class="hx-kpi"><small>Rappel · temps de réponse</small>{rec}{lat}</div>'
      '</div>', unsafe_allow_html=True)

  if k["pending"] > st.session_state.get("last_pending", 0):
      st.audio(beep(), format="audio/wav", autoplay=True)
  st.session_state["last_pending"] = k["pending"]

  # ---- badge du rail (nombre à valider) et barres de gravité de la file
  ordered = sorted(incidents, key=lambda i: (i["status"] != PENDING, SEV_RANK.get(i["severity"], 9),
                                             -(parse_ts(i["detected_at"]).timestamp() if i["detected_at"] else 0)))
  ids = [i["incident_id"] for i in incidents]
  if st.session_state.get("focus") not in ids and ordered:
      st.session_state["focus"] = ordered[0]["incident_id"]
  focus = next((i for i in incidents if i["incident_id"] == st.session_state.get("focus")), None)
  css = []
  if k["pending"]:
      css.append(f'.st-key-nav_enq button::after {{ content:"{k["pending"]}"; position:absolute; top:4px; right:6px; '
                 'background:var(--human); color:#000; font-size:.62rem; font-weight:700; border-radius:8px; padding:0 5px; }')

  rail, queue_col, main = st.columns([0.78, 2.6, 8], gap="small")

  # ---- rail
  with rail:
      with st.container(key="rail"):
          for v in VIEWS:
              st.button(v, key=f"nav_{NAV_KEYS[v]}", icon=VIEW_ICONS[v], use_container_width=True,
                        type="primary" if v == view else "secondary", on_click=set_view, args=(v,))

  # ---- file d'incidents
  with queue_col:
      filt = st.segmented_control("Filtre", ["Tous", "À valider", "Critiques"], default="Tous", key="qfilter",
                                  label_visibility="collapsed") or "Tous"
      shown = [i for i in ordered if filt == "Tous" or (filt == "À valider" and i["status"] == PENDING)
               or (filt == "Critiques" and i["severity"] == "Critique")]
      st.markdown(f'<div class="hx-ph">Incidents <small>{len(shown)}, à valider d\'abord</small></div>',
                  unsafe_allow_html=True)
      with st.container(key="queue"):
          if not shown:
              st.markdown('<p class="ct-lead">Aucun incident. Lancez la lecture en direct depuis la barre latérale.</p>',
                          unsafe_allow_html=True)
          for i in shown[:40]:
              color = SEV.get(i["severity"], MUTED)
              css.append(f'.st-key-q_{i["incident_id"]} button {{ box-shadow:inset 4px 0 0 {color} !important; }}')
              if i["incident_id"] in new_ids:
                  css.append(f'.st-key-q_{i["incident_id"]} button {{ animation:ct-flash 2.6s ease-out; }}')
              when = parse_ts(i["first_event_ts"]).strftime("%H:%M") if i["first_event_ts"] else ""
              mark = "  \n:orange[● à valider]" if i["status"] == PENDING else ""
              st.button(f"**{ATTACK_FR.get(i['attack_type'], i['attack_type'])}** · {when}  \n"
                        f"`{i['entity']}` · {i['severity']}{mark}",
                        key=f"q_{i['incident_id']}", use_container_width=True,
                        type="primary" if focus and i["incident_id"] == focus["incident_id"] else "secondary",
                        on_click=open_incident, args=(i["incident_id"],))
          if len(shown) > 40:
              st.markdown(f'<p class="ct-src">{len(shown) - 40} incidents plus anciens dans la vue Contrôle, '
                          'tableau complet.</p>', unsafe_allow_html=True)
  st.markdown("<style>" + "\n".join(css) + "</style>", unsafe_allow_html=True)

  with main:
      if agent.detector is None:
          st.markdown('<div class="ct-human">Aucun modèle n\'est entraîné : lancez <b>python -m cybertron demo</b>. '
                      'En attendant, seules les signatures détectent.</div>', unsafe_allow_html=True)

      # ================================================================ Contrôle
      if view == "Contrôle":
          m, p = st.columns([1.75, 1], gap="medium")
          with m:
              st.markdown('<div class="hx-card hx-map"><h4>Flux suspects</h4><p class="s">Les 8 incidents les plus récents : '
                          'qui agit, et ce qui est visé. L\'épaisseur suit le nombre d\'événements.</p>'
                          + flow_map(sorted(incidents, key=lambda i: i["detected_at"] or "", reverse=True)) + "</div>",
                          unsafe_allow_html=True)
              if 0 < agent.stream_pos:
                  raws = []
                  for line in agent.stream_lines[max(0, agent.stream_pos - 7): agent.stream_pos]:
                      try:
                          raws.append(json.loads(line))
                      except ValueError:
                          continue
                  src = "Dernières lignes ingérées"
              else:
                  raws = [i["raw_log"] for i in sorted(incidents, key=lambda i: i["first_event_ts"] or "")[-7:]
                          if i.get("raw_log")]
                  src = "Journal d'origine des derniers incidents"
              lines = "".join(f'<div class="{c}">{esc(t)}</div>' for c, t in (log_line(r) for r in raws))
              st.markdown(f'<div class="hx-card hx-log"><h4>Journal brut</h4><p class="s">{src}</p>'
                          f'<div class="hx-pre">{lines or "Aucune ligne pour l&#39;instant."}</div></div>', unsafe_allow_html=True)
          with p:
              if focus:
                  md = score_of(focus)
                  st.markdown(
                      '<div class="hx-card hx-peek"><h4>Aperçu</h4>'
                      f'{chip(focus["severity"], SEV.get(focus["severity"], MUTED), "transparent")} {status_chip(focus["status"])}'
                      f'<div class="ttl">{esc(ATTACK_FR.get(focus["attack_type"]))} · {esc(focus["entity"])}</div><dl>'
                      f'<dt>Incident</dt><dd>{esc(focus["incident_id"])}</dd>'
                      f'<dt>Détecté par</dt><dd>{esc(focus["trigger"])}</dd>'
                      + (f'<dt>Score ML</dt><dd>{esc(md["score"])} (seuil {esc(md["threshold"])})</dd>'
                         if md.get("score") is not None else "")
                      + f'<dt>Événements</dt><dd>{focus["event_count"]}</dd>'
                      f'<dt>Action</dt><dd>{esc(focus["action_taken"])}</dd></dl>'
                      f'<div class="hx-why">{esc((focus["explanation"] or "")[:260])}{"…" if len(focus["explanation"] or "") > 260 else ""}</div>'
                      '</div>', unsafe_allow_html=True)
                  st.button("Ouvrir le dossier" + (" et décider" if focus["status"] == PENDING else ""),
                            type="primary", use_container_width=True, on_click=open_incident,
                            args=(focus["incident_id"],), key="peek_open")
              else:
                  st.markdown('<div class="hx-card"><h4>Aperçu</h4><p class="s">Sélectionnez un incident dans la file.</p></div>',
                              unsafe_allow_html=True)
          with st.expander(f"Toutes les alertes, avec filtres ({len(incidents)})"):
              counts = {s: sum(1 for i in incidents if i["severity"] == s) for s in SEV}
              total_inc = max(1, len(incidents))
              st.markdown(
                  '<div class="ct-split">' + "".join(
                      f'<div style="width:{100 * n / total_inc:.2f}%;background:{SEV[s]}" title="{s} : {n}"></div>'
                      for s, n in counts.items() if n) + '</div><div class="ct-legend">' + "".join(
                      f'<span><span class="ct-sevdot" style="background:{SEV[s]}"></span>{s} : {n}</span>'
                      for s, n in counts.items()) + "</div>", unsafe_allow_html=True)
              f1, f2, f3 = st.columns([2, 2, 1.2])
              sev = f1.multiselect("Sévérité", list(SEV), default=list(SEV))
              status_opts = {v[0]: key for key, v in STATUS.items()}
              stat = f2.multiselect("Statut", list(status_opts), default=list(status_opts))
              attack = f3.selectbox("Attaque", ["Toutes"] + list(ATTACK_FR.values()))
              wanted = {status_opts[s] for s in stat}
              rows = []
              for i in incidents[:400]:
                  if i["severity"] not in sev or i["status"] not in wanted:
                      continue
                  if attack != "Toutes" and ATTACK_FR.get(i["attack_type"]) != attack:
                      continue
                  rows.append({
                      "sev": sev_cell(i["severity"]), "_sev": i["severity"], "status": status_chip(i["status"]),
                      "ts": short_ts(i["first_event_ts"]), "type": ATTACK_FR.get(i["attack_type"]),
                      "entity": f'<span class="ct-mono">{esc(i["entity"])}</span>', "conf": f"{i['confidence']:.2f}",
                      "det": i["trigger"], "n": i["event_count"], "id": i["incident_id"],
                  })
              table(rows, [("sev", "Sévérité"), ("status", "Statut"), ("ts", "Premier événement (UTC)"),
                           ("type", "Attaque"), ("entity", "IP ou compte"), ("conf", "Confiance"), ("det", "Détecté par"),
                           ("n", "Événements"), ("id", "Incident")],
                    raw={"sev", "status", "entity"}, num={"conf", "n"}, row_style=lambda r: SEV.get(r["_sev"]),
                    empty="Aucune alerte ne correspond à ces filtres.",
                    row_class=lambda r: "ct-new" if r["id"] in st.session_state.get("new_ids", set()) else "")
              if rows:
                  c1, c2 = st.columns([3, 1])
                  pick = c1.selectbox("Ouvrir une alerte", [r["id"] for r in rows],
                                      format_func=lambda x: next(incident_label(i) for i in incidents if i["incident_id"] == x),
                                      label_visibility="collapsed")
                  c2.button("Ouvrir le dossier", use_container_width=True, on_click=open_incident, args=(pick,),
                            key="table_open")

      # ================================================================ Enquête
      elif view == "Enquête":
          if not focus:
              st.markdown('<div class="hx-card"><h4>Dossier d\'enquête</h4><p class="s">Aucun incident pour l\'instant : '
                          'ingérez le flux simulé depuis la barre latérale.</p></div>', unsafe_allow_html=True)
          else:
              i = focus
              md = score_of(i)
              pb = agent.playbooks.playbooks.get(i["playbook"]) or {"name": i["playbook"], "action": i["action_proposed"]}
              sev_color = SEV.get(i["severity"], MUTED)
              detected = parse_ts(i["detected_at"])
              st.markdown(
                  f'<div class="hx-crumb">Salle de contrôle / {esc(i["incident_id"])}</div>'
                  f'<div class="hx-head"><div><h2>{esc(headline(i))}</h2>'
                  f'<p>{esc(ATTACK_FR.get(i["attack_type"]))} · {i["event_count"]} événements · '
                  f'détecté le {detected:%d/%m à %H:%M:%S} UTC · réponse en {i["latency_ms"]:.0f} ms</p></div>'
                  f'<div class="right"><code>{esc(i["incident_id"])}</code>'
                  f'<div class="hx-sev" style="color:{sev_color}"><i></i>Gravité {esc(i["severity"].lower())}</div>'
                  f'<div style="margin-top:6px">{status_chip(i["status"])}</div></div></div>'
                  + chain_steps(i, md), unsafe_allow_html=True)

              left, right = st.columns([1.05, 1], gap="large")
              with left:
                  items = [("f", i["first_event_ts"], "Premier événement suspect (heure du journal)"),
                           ("f", i["last_event_ts"], f"Dernier événement rattaché, {i['event_count']} au total")]
                  for rec in store.audit_records(incident_id=i["incident_id"]):
                      if rec["record_type"] == "detection":
                          items.append(("d", rec["timestamp"], f"Détection, playbook {i['playbook']} déclenché"))
                      elif rec["record_type"] in ("detection_update", "playbook_update"):
                          items.append(("d", rec["timestamp"], rec["comment"]))
                      elif rec["record_type"] == "human_decision":
                          items.append(("h", rec["timestamp"], f"Décision « {rec['decision']} » de {rec['human_operator_id']}"))
                      elif rec["record_type"] == "feedback":
                          items.append(("h", rec["timestamp"], f"Retour « {rec['decision']} » de {rec['human_operator_id']}"))
                  st.markdown('<div class="hx-card"><h4>Ce qui s\'est passé</h4><ul class="ct-tl" style="margin-top:10px">'
                              + "".join(f'<li class="{"h" if c == "h" else ""}" style="animation-delay:{0.15 + n * 0.15:.2f}s">'
                                        f'<div class="t">{esc(short_ts(t))}</div>{esc(txt)}</li>'
                                        for n, (c, t, txt) in enumerate(items)) + "</ul></div>", unsafe_allow_html=True)
                  gauge = position_gauge(md)
                  if gauge:
                      st.markdown('<div class="hx-card"><h4>Où se place cet épisode pour le modèle</h4>'
                                  '<p class="s">Plus le point est à gauche du seuil, plus l\'épisode est loin de l\'activité '
                                  f'normale apprise (score {esc(md["score"])}, modèle v{esc(md.get("model_version"))}).</p>'
                                  f'{gauge}</div>', unsafe_allow_html=True)
                  rows = [{"var": FEATURE_LABELS.get(n, n), "val": v.get("value"),
                           "norm": v.get("normal") if v.get("normal") is not None else "–"}
                          for n, v in (i["key_vars"] or {}).items() if n != "user"]
                  st.markdown('<div class="hx-card" style="padding-bottom:4px"><h4>Valeurs observées</h4></div>',
                              unsafe_allow_html=True)
                  table(rows, [("var", "Variable"), ("val", "Observé"), ("norm", "Normal")], num={"val", "norm"})
              with right:
                  mode = i["explanation_mode"] or ""
                  src = "Rédigée par le LLM local (Ollama)." if mode == "llm" else \
                      "Rédigée par les modèles de phrases de secours (" + mode.replace("fallback:", "") + ")."
                  st.markdown(f'<div class="hx-card"><h4>Explication de l\'agent</h4><div class="hx-expl">{esc(i["explanation"])}'
                              f'</div>{checks(i)}<div class="ct-src">{src} Le LLM explique, il ne choisit jamais la '
                              'réponse.</div></div>', unsafe_allow_html=True)
                  st.markdown(
                      f'<div class="hx-card"><h4>Réponse</h4>'
                      f'<div class="hx-peek"><dl><dt>Playbook</dt><dd>{esc(pb["name"])} ({esc(i["playbook"])})</dd>'
                      f'<dt>Prévu</dt><dd>{esc(pb["action"])}</dd><dt>Exécuté</dt><dd>{esc(i["action_taken"])}</dd>'
                      f'<dt>Confiance</dt><dd>{i["confidence"]:.2f}</dd>'
                      + (f'<dt>Mode de décision</dt><dd>{esc(i["decision_mode"])} : {esc(i["decision_reason"])}</dd>'
                         if i.get("decision_mode") else "")
                      + (f'<dt>Décision</dt><dd>{esc(i["decision"])} par {esc(i["decided_by"])} : '
                         f'{esc(i["decision_comment"])}</dd>' if i["decided_by"] else "")
                      + "".join(f'<dt>Ticket</dt><dd>{esc(t["ticket_id"])} ({esc(t["priority"])}) pour {esc(t["assignee"])}</dd>'
                                for t in store.tickets() if t["incident_id"] == i["incident_id"])
                      + "".join(f'<dt>Notification</dt><dd>{esc(n["recipient"])} · {esc(short_ts(n["created_at"]))}</dd>'
                                for n in store.notifications(i["incident_id"]))
                      + '</dl></div><p class="ct-src">'
                      + (f'Mode réel ({esc(agent.responder.describe())}) : les blocages sont exécutés sur la machine '
                         'protégée, dans le réseau du laboratoire, hors liste blanche, et peuvent être annulés.'
                         if agent.responder else
                         'Toutes les actions sont simulées : rien n\'est exécuté hors du laboratoire.')
                      + '</p></div>', unsafe_allow_html=True)
                  if i["status"] == PENDING:
                      with st.container(key="decision", border=False):
                          held = [st_ for st_ in pb.get("steps", []) if st_["requires_human"]]
                          locked = ("La quarantaine reste verrouillée" if held and all(x["action"] == "quarantine" for x in held)
                                    else "L'alerte est affichée ; les étapes soumises à validation restent verrouillées")
                          st.markdown('<div class="hx-card hx-dec" style="margin-bottom:6px"><h4>Votre décision</h4>'
                                      f'<p class="s">{esc(locked)} jusqu\'à votre décision, signée et '
                                      'scellée dans le journal d\'audit.</p></div>', unsafe_allow_html=True)
                          labels = agent.playbooks.decisions(i["playbook"])
                          with st.form(f"decide-{i['incident_id']}"):
                              decision = st.radio("Votre décision", list(labels), horizontal=True, format_func=labels.get)
                              comment = st.text_area("Justification", placeholder="Ce qui motive votre décision (obligatoire)")
                              if st.form_submit_button("Enregistrer la décision", use_container_width=True):
                                  try:
                                      agent.human_decision(i["incident_id"], decision, st.session_state["analyst"], comment)
                                      st.toast("Décision enregistrée et scellée dans le journal d'audit.")
                                      st.rerun()
                                  except ValueError as exc:
                                      msg = str(exc)
                                      if "analyste" in msg:
                                          msg = "Connectez-vous dans la barre latérale (section Analyste)."
                                      elif "Justification" in msg:
                                          msg = "Ajoutez une justification avant d'enregistrer."
                                      st.error(msg)
              c1, c2 = st.columns([1, 1])
              c1.download_button("Télécharger le rapport post-incident (Markdown)", incident_report(store, i["incident_id"]),
                                 file_name=f"{i['incident_id']}.md", mime="text/markdown", use_container_width=True)
              with st.expander("Journal brut, copie exacte"):
                  st.json(i["raw_log"])
              decided = [x for x in incidents if x["decided_at"]][:25]
              with st.expander(f"Décisions récentes ({len(decided)})"):
                  table([{"entity": f'<span class="ct-mono">{esc(x["entity"])}</span>', "decision": status_chip(x["status"]),
                          "by": x["decided_by"], "at": short_ts(x["decided_at"]), "why": x["decision_comment"],
                          "delay": fmt_mttv((parse_ts(x["decided_at"]) - parse_ts(x["detected_at"])).total_seconds())}
                         for x in decided],
                        [("entity", "Compte"), ("decision", "Résultat"), ("by", "Analyste"), ("at", "Décidé le (UTC)"),
                         ("delay", "Délai"), ("why", "Justification")], raw={"entity", "decision"},
                        empty="Aucune décision pour l'instant.")

      # ================================================================ Analyse
      elif view == "Analyse":
          g, s = st.columns([2.2, 1], gap="medium")
          with g:
              st.markdown('<div class="hx-card"><h4>Incidents de la journée</h4><p class="s">Un point par incident, placé à '
                          'l\'heure du premier événement. Sa taille suit le nombre d\'événements ; survolez-le pour le détail.</p>'
                          + day_timeline(incidents) +
                          '<div class="hx-legend"><span><i style="background:#F87171"></i>critique</span>'
                          '<span><i style="background:#FB923C"></i>élevé</span><span><i style="background:#FACC15"></i>moyen</span>'
                          f'<span><i style="background:{HUMAN}"></i>en attente de validation</span></div></div>',
                          unsafe_allow_html=True)
          with s:
              if ba:
                  first, last = ba
                  def stat(label, a, b, note):
                      return (f'<div class="hx-stat"><small>{esc(label)}</small><div class="ba">'
                              + (f"<s>{pct(a)}</s>" if a != b else "") + f"<b>{pct(b)}</b><em>{esc(note)}</em></div></div>")
                  gain = 100 * ((last.get("precision") or 0) - (first.get("precision") or 0))
                  fa, fb = first.get("false_positive_rate"), last.get("false_positive_rate")
                  st.markdown(
                      stat("Précision", first.get("precision"), last.get("precision"), f"{gain:+.1f} pts".replace(".", ","))
                      + stat("Taux de faux positifs", fa, fb, f"÷ {fa / fb:.0f}" if fa and fb and fb < fa else "stable")
                      + stat("Rappel", first.get("recall"), last.get("recall"),
                             "stable" if first.get("recall") == last.get("recall") else "")
                      + '<p class="ct-src">Valeur barrée : avant adaptation du modèle. Mesures sur la journée de test, '
                        'jamais utilisée pour apprendre.</p>', unsafe_allow_html=True)
              else:
                  st.markdown('<div class="hx-card"><h4>Mesures</h4><p class="s">Aucune mesure : lancez une évaluation '
                              'ci-dessous.</p></div>', unsafe_allow_html=True)
          h, t = st.columns([1.35, 1], gap="medium")
          with h:
              st.markdown('<div class="hx-card"><h4>Activité suspecte par heure</h4><p class="s">Plus la case est claire, '
                          'plus il y a d\'incidents à cette heure.</p>' + heatmap(incidents) + "</div>", unsafe_allow_html=True)
          with t:
              agg: dict[str, list] = {}
              for i in incidents:
                  a = agg.setdefault(i["entity"], [0, i["severity"]])
                  a[0] += i["event_count"]
                  if SEV_RANK.get(i["severity"], 9) < SEV_RANK.get(a[1], 9):
                      a[1] = i["severity"]
              top = sorted(agg.items(), key=lambda kv: -kv[1][0])[:6]
              peak = top[0][1][0] if top else 1
              st.markdown('<div class="hx-card"><h4>Entités les plus actives</h4><p class="s">Événements suspects '
                          'rattachés à des incidents</p><ul class="hx-top5">' + "".join(
                              f'<li><code>{esc(e)}</code><span class="bar"><i style="width:{100 * n / peak:.0f}%;'
                              f'background:{SEV.get(sv, MUTED)};animation-delay:{0.1 * r:.1f}s"></i></span><b>{n}</b></li>'
                              for r, (e, (n, sv)) in enumerate(top)) + "</ul>"
                          + ("" if top else '<p class="s">Rien pour l\'instant.</p>') + "</div>", unsafe_allow_html=True)

          heading("Adaptation du modèle",
                  "Vos retours corrigent le modèle : un faux positif confirmé élargit le comportement normal, une attaque "
                  "manquée resserre le seuil. Chaque réentraînement crée une nouvelle version, mesurée avant et après.")
          a, b = st.columns(2, gap="large")
          with a:
              heading("Qualifier une alerte", level=2)
              unlabeled = [i for i in incidents if not i["feedback_label"] and i["status"] != "REJECTED"]
              if unlabeled:
                  with st.form("label"):
                      inc = st.selectbox("Alerte", unlabeled, format_func=incident_label)
                      label = st.radio("Verdict", ["false_positive", "true_positive"], horizontal=True,
                                       format_func={"false_positive": "Faux positif", "true_positive": "Vraie attaque"}.get)
                      comment = st.text_input("Commentaire", placeholder="Facultatif")
                      if st.form_submit_button("Envoyer le retour"):
                          if not st.session_state["analyst"].strip():
                              st.error("Connectez-vous dans la barre latérale (section Analyste).")
                          else:
                              agent.label_incident(inc["incident_id"], label, st.session_state["analyst"], comment)
                              st.toast("Retour ajouté au buffer de réentraînement.")
                              st.rerun()
              else:
                  st.markdown('<p class="ct-lead">Toutes les alertes ont déjà été qualifiées.</p>', unsafe_allow_html=True)
          with b:
              heading("Signaler une attaque manquée", level=2)
              with st.form("missed"):
                  raw = st.text_area("Journaux JSON de l'attaque", height=128,
                                     placeholder='Une ligne par événement, ex. {"type": "auth", "timestamp": …}')
                  comment = st.text_input("Ce que l'agent aurait dû voir", placeholder="Facultatif")
                  if st.form_submit_button("Ajouter l'exemple"):
                      lines = [line for line in raw.splitlines() if line.strip()]
                      if not st.session_state["analyst"].strip():
                          st.error("Connectez-vous dans la barre latérale (section Analyste).")
                      elif not lines:
                          st.error("Collez au moins une ligne JSON.")
                      else:
                          n = agent.report_missed_attack(lines, st.session_state["analyst"], comment)
                          st.toast(f"{n} événement(s) ajouté(s) au buffer.") if n else \
                              st.error("Aucune ligne valide : vérifiez le format JSON des journaux.")

          heading("Buffer de réentraînement", level=2)
          pending_fb = store.pending_feedback()
          counts = {}
          for fb in pending_fb:
              counts[fb["label"]] = counts.get(fb["label"], 0) + 1
          m1, m2, m3 = st.columns(3)
          m1.metric("Exemples normaux (faux positifs)", counts.get("false_positive", 0))
          m2.metric("Exemples d'attaque (manquées)", counts.get("false_negative", 0))
          m3.metric("Vraies attaques confirmées", counts.get("true_positive", 0))
          c1, c2, _ = st.columns([1, 1.3, 1])
          if c1.button("Réentraîner le modèle", disabled=not pending_fb or agent.detector is None, use_container_width=True):
              if not st.session_state["analyst"].strip():
                  st.error("Connectez-vous dans la barre latérale (section Analyste).")
              else:
                  try:
                      with st.spinner("Réentraînement, puis comparaison des deux versions sur la journée de validation…"):
                          res = agent.retrain(st.session_state["analyst"])
                  except RuntimeError as exc:
                      st.error(str(exc))
                  else:
                      if res["promoted"]:
                          st.toast(f"Modèle v{res['to_version']} promu (remplace v{res['from_version']}).")
                      else:
                          st.toast(f"Modèle v{res['to_version']} rejeté : v{res['kept_version']} reste en service.")
                      st.session_state["last_promotion"] = res
                      st.rerun()
          test_path = Path(cfg["paths"]["data_dir"]) / "test_day.jsonl"
          if c2.button("Mesurer le modèle actuel", disabled=agent.detector is None or not test_path.exists(),
                       use_container_width=True, help="Rejoue la journée de test, jamais utilisée pour apprendre."):
              with st.spinner("Mesure sur la journée de test…"):
                  m = evaluate(cfg, agent.detector, read_jsonl(test_path))
              store.add_evaluation("mesure depuis le tableau de bord", m["model_version"], m)
              st.rerun()

          lp = st.session_state.get("last_promotion")
          if lp:
              st.markdown(f'<div class="{"ct-ok" if lp["promoted"] else "ct-human"}">Dernier réentraînement : '
                          f'v{lp["to_version"]} {"promu" if lp["promoted"] else "rejeté, v" + str(lp["kept_version"]) + " reste en service"}. '
                          f'{esc(lp["reason"])}</div>', unsafe_allow_html=True)
          evals = store.evaluations()
          if evals:
              with st.expander("Historique des mesures"):
                  table([{"when": short_ts(e["created_at"]), "name": e["name"], "v": f"v{e['model_version']}",
                          "recall": pct(e["metrics"].get("recall")), "fpr": pct(e["metrics"].get("false_positive_rate")),
                          "prec": pct(e["metrics"].get("precision")), "lat": e["metrics"].get("latency_ms_mean")}
                         for e in reversed(evals)],
                        [("when", "Mesuré le"), ("name", "Mesure"), ("v", "Modèle"), ("recall", "Rappel"),
                         ("fpr", "Faux positifs"), ("prec", "Précision"), ("lat", "Réponse moy. (ms)")],
                        num={"recall", "fpr", "prec", "lat"})
          registry = Path(cfg["paths"]["models_dir"]) / "registry.json"
          if registry.exists():
              with st.expander("Versions du modèle"):
                  reg = json.loads(registry.read_text(encoding="utf-8"))
                  table([{"v": f"v{r['version']}", "algo": r.get("algorithm", ""), "at": short_ts(r["trained_at"]),
                          "status": r.get("status", "promu"), "why": (r.get("promotion") or {}).get("reason", ""),
                          "fb": sum(r["feedback_normals"].values()), "fn": sum(r["feedback_attacks"].values())}
                         for r in reversed(reg)],
                        [("v", "Version"), ("status", "Promotion"), ("algo", "Algorithme"), ("at", "Entraîné le"),
                         ("fb", "Exemples normaux ajoutés"), ("fn", "Exemples d'attaque"), ("why", "Décision")],
                        num={"fb", "fn"})
          report = Path(cfg["paths"]["reports_dir"]) / "adaptation_report.md"
          if report.exists():
              with st.expander("Rapport de mesures avant / après"):
                  st.markdown(report.read_text(encoding="utf-8"))
          novel = Path(cfg["paths"]["reports_dir"]) / "adaptation_nouvelles_attaques.md"
          if novel.exists():
              with st.expander("Rapport avant / après, nouvelles attaques jamais vues (P4)"):
                  st.markdown(novel.read_text(encoding="utf-8"))

      # ================================================================ Audit
      else:
          heading("Journal d'audit",
                  "Chaque détection, décision, retour et réentraînement est scellé par un hash SHA-256 chaîné au "
                  "précédent : la moindre modification casse la chaîne.")
          f1, f2 = st.columns([1, 1])
          types = {"Tous les types": None, "Détections": "detection", "Mises à jour d'incident": "detection_update",
                   "Changements de playbook": "playbook_update",
                   "Décisions humaines": "human_decision", "Retours analyste": "feedback", "Réentraînements": "retrain",
                   "Injections d'attaque": "injection", "Actions réelles": "real_action",
                   "Annulations d'action": "real_rollback", "Connexions": "login"}
          rtype = f1.selectbox("Type d'entrée", list(types))
          inc = f2.text_input("Incident", placeholder="ex. INC-5BC1DA8F12 (facultatif)")
          records = store.audit_records(types[rtype], inc.strip() or None)
          c1, c2, c3 = st.columns(3)
          if c1.button("Vérifier l'intégrité", use_container_width=True):
              res = store.verify_audit()
              res["at"] = datetime.now().timestamp()  # rejoue l'animation à chaque vérification
              st.session_state["integrity"] = res
          c2.download_button("Exporter en JSON (SIEM)", export_audit(records, "json"), "audit_cybertron.json",
                             "application/json", use_container_width=True)
          c3.download_button("Exporter en CSV", export_audit(records, "csv"), "audit_cybertron.csv", "text/csv",
                             use_container_width=True)
          res = st.session_state.get("integrity")
          if res:
              # Les derniers maillons de la chaîne s'allument un par un (rouge si l'un est altéré)
              chain = store.audit_records()[-10:]
              bad = {int(n) for p in res["problems"] for n in re.findall(r"ligne (\d+)", p)}
              blocks = []
              for n, r in enumerate(chain):
                  if n:
                      blocks.append(f'<span class="lnk" style="animation-delay:{n * 0.16:.2f}s"></span>')
                  blocks.append(f'<span class="blk{" bad" if r["seq"] in bad else ""}" style="animation-delay:{n * 0.16 + 0.08:.2f}s">'
                                f'n° {r["seq"]}<b>{r["hash"][:8]}</b></span>')
              st.markdown(f'<div class="ct-chain{" ok" if res["ok"] else ""}" data-run="{res.get("at", 0)}" '
                          f'aria-label="Chaîne de hash">{"".join(blocks)}</div>',
                          unsafe_allow_html=True)
              if res["ok"]:
                  st.markdown(f'<div class="ct-ok">Chaîne intègre : les {res["records"]} entrées ont été recalculées '
                              'dans SQLite et dans le fichier JSON.</div>', unsafe_allow_html=True)
              else:
                  st.markdown('<div class="ct-bad">Altération détectée :<br>' + "<br>".join(esc(p) for p in res["problems"][:8])
                              + "</div>", unsafe_allow_html=True)
          kinds = {"detection": "Détection", "detection_update": "Mise à jour", "playbook_update": "Playbook",
                   "human_decision": "Décision humaine",
                   "feedback": "Retour analyste", "retrain": "Réentraînement",
                   "injection": "Injection (labo)", "real_action": "Action réelle",
                   "real_rollback": "Annulation d'action", "login": "Connexion"}
          table([{"seq": r["seq"], "ts": short_ts(r["timestamp"]), "type": kinds.get(r["record_type"], r["record_type"]),
                  "inc": r["incident_id"] or "–", "what": r["action_taken"] or r["comment"] or "",
                  "op": r["human_operator_id"] or "agent", "hash": f'<span class="ct-mono">{r["hash"][:12]}…</span>'}
                 for r in reversed(records[-300:])],
                [("seq", "N°"), ("ts", "Horodatage (UTC)"), ("type", "Type"), ("inc", "Incident"), ("what", "Contenu"),
                 ("op", "Auteur"), ("hash", "Hash SHA-256")], raw={"hash"}, num={"seq"},
                empty="Le journal est vide : il se remplit dès la première détection.")

  # Fin de la lecture en direct : un dernier rafraîchissement complet arrête le minuteur
  if st.session_state.get("live") and agent.stream_pos >= len(agent.stream_lines) \
          and not st.session_state.get("live_done"):
      st.session_state["live_done"] = True
      st.rerun()


# Pendant la lecture en direct, seule la zone principale se rafraîchit toute seule (toutes les 1,5 s)
_live = bool(st.session_state.get("live")) and agent.stream_pos < len(agent.stream_lines)
if _live:
    st.session_state["live_done"] = False
st.fragment(run_every=1.5 if _live else (5 if st.session_state.get("autorefresh") else None))(main_area)()
