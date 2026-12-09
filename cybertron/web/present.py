"""Présentation : indicateurs, libellés et schémas SVG de l'interface web.

Tout ce qui était calculé dans l'ancien tableau de bord Streamlit, sans dépendance à Streamlit. Les SVG
n'utilisent que les variables CSS d'Adminator (``--danger``, ``--border``...) : ils suivent donc le
thème clair ou sombre sans rien recalculer.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from html import escape

from markupsafe import Markup

from ..features import FEATURE_LABELS
from ..playbooks import PENDING
from ..report import ATTACK_FR

SEV_ORDER = ["Critique", "Élevé", "Moyen", "Faible"]
SEV_RANK = {s: n for n, s in enumerate(SEV_ORDER)}
SEV_VAR = {"Critique": "var(--danger)", "Élevé": "var(--orange)", "Moyen": "var(--warning)", "Faible": "var(--t-light)"}
SEV_TAG = {"Critique": "t-unavail", "Élevé": "t-used", "Moyen": "t-old", "Faible": ""}
PENDING_VAR = "var(--purple)"
# statut -> (libellé, classe de l'étiquette Adminator)
STATUS = {
    "AUTO_EXECUTED": ("Exécuté", "t-info"),
    PENDING: ("À valider", "t-new"),
    "EXECUTED": ("Quarantaine", "t-active"),
    "REJECTED": ("Faux positif", ""),
    "ESCALATED": ("Escaladé", "t-used"),
}
KINDS = {"detection": "Détection", "detection_update": "Mise à jour", "playbook_update": "Playbook",
         "human_decision": "Décision humaine", "feedback": "Retour analyste", "retrain": "Réentraînement",
         "injection": "Injection (labo)", "real_action": "Action réelle", "real_rollback": "Annulation d'action",
         "login": "Connexion", "account": "Compte", "protection": "Mode de protection"}
VIEWS = [("control", "Contrôle"), ("investigation", "Enquête"), ("analysis", "Analyse"), ("audit", "Audit")]


_DAYS = ["Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"]
_MONTHS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre",
           "décembre"]


def today_fr() -> str:
    """« Mardi · 1er décembre · 2026 », pour le bandeau d'accueil."""
    d = datetime.now()
    return f"{_DAYS[d.weekday()]} · {'1er' if d.day == 1 else d.day} {_MONTHS[d.month - 1]} · {d.year}"


def esc(value) -> str:
    return escape("" if value is None else str(value))


def parse_ts(text: str | None):
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def short_ts(text: str | None) -> str:
    t = parse_ts(text)
    return t.strftime("%d/%m %H:%M:%S") if t else ""


def fmt_delay(seconds) -> str:
    if seconds is None:
        return "–"
    return f"{seconds / 60:.1f} min" if seconds >= 60 else f"{seconds:.0f} s"


def pct(x) -> str:
    if x is None:
        return "–"
    return (f"{100 * x:.2f} %" if 0 < x < 0.1 else f"{100 * x:.1f} %".replace(".0 %", " %")).replace(".", ",")


def sev_color(i: dict) -> str:
    return PENDING_VAR if i["status"] == PENDING else SEV_VAR.get(i["severity"], "var(--t-light)")


def attack_label(kind: str) -> str:
    return ATTACK_FR.get(kind, kind)


def ordered(incidents: list[dict]) -> list[dict]:
    """À valider d'abord, puis par gravité, puis les plus récents."""
    return sorted(incidents, key=lambda i: (i["status"] != PENDING, SEV_RANK.get(i["severity"], 9),
                                            -(parse_ts(i["detected_at"]).timestamp() if i["detected_at"] else 0)))


def kpis(store, incidents: list[dict]) -> dict:
    decided = [i for i in incidents if i["decided_at"]]
    durations = [(parse_ts(i["decided_at"]) - parse_ts(i["detected_at"])).total_seconds() for i in decided]
    week_ago = datetime.now(timezone.utc) - timedelta(days=7)
    approved = sum(1 for i in decided if i["decision"] == "approve")
    lat = [i["latency_ms"] for i in incidents if i["latency_ms"] is not None]
    return {
        "incidents": len(incidents),
        "pending": sum(1 for i in incidents if i["status"] == PENDING),
        "critical": sum(1 for i in incidents if i["severity"] == "Critique"),
        "mttv": (sum(durations) / len(durations)) if durations else None,
        "quarantines": sum(1 for q in store.quarantined_accounts() if parse_ts(q["quarantined_at"]) >= week_ago),
        "approval": approved / len(decided) if decided else None,
        "latency": sum(lat) / len(lat) if lat else None,
    }


def before_after(store):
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


def score_of(store, i: dict) -> dict:
    det = store.audit_records(record_type="detection", incident_id=i["incident_id"])
    return det[0]["detection_metadata"] if det else {}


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


def log_line(raw: dict) -> tuple[str, str]:
    """Ligne de journal compacte : (classe CSS, texte)."""
    ts = (raw.get("timestamp") or "")[11:19]
    t = raw.get("type")
    if t == "auth":
        return ("w" if raw.get("status") == "failure" else ""), \
            f"{ts}  auth   {raw.get('status', '?'):<8} user={raw.get('user')} src={raw.get('src_ip')}"
    if t == "privilege":
        denied = not raw.get("granted", True)
        return ("c" if denied else ""), \
            f"{ts}  priv   {'refusé' if denied else 'accordé':<8} {raw.get('user')} « {raw.get('command')} »"
    if t == "network":
        return "", (f"{ts}  net    {raw.get('src_ip')} → {raw.get('dst_ip')}:{raw.get('dst_port')} "
                    f"{raw.get('bytes_out', 0):,} o".replace(",", " "))
    return "", f"{ts}  {json.dumps(raw, ensure_ascii=False)[:110]}"


def checks(i: dict) -> list[tuple[str, bool]]:
    """Faits de l'explication retrouvés dans les données de l'incident (garde-fou anti-invention)."""
    text = i["explanation"] or ""
    items = [(f"entité {i['entity']}", i["entity"] in text)]
    for name, v in (i["key_vars"] or {}).items():
        if name == "user" or v.get("value") is None:
            continue
        items.append((f"{FEATURE_LABELS.get(name, name)} = {v['value']}", str(v["value"]) in text))
    return items[:5]


def key_var_rows(i: dict) -> list[dict]:
    return [{"var": FEATURE_LABELS.get(n, n), "val": v.get("value"),
             "norm": v.get("normal") if v.get("normal") is not None else "–"}
            for n, v in (i["key_vars"] or {}).items() if n != "user"]


def chain_steps(agent, store, i: dict, md: dict) -> list[dict]:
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
        ("" if i["status"] == PENDING else "done", "Audit", f"scellé n° {audit[0]['seq']}" if audit else "—"),
    ]
    return [{"state": s, "title": t, "sub": sub} for s, t, sub in steps]


def timeline_items(store, i: dict) -> list[dict]:
    items = [{"kind": "f", "ts": i["first_event_ts"], "text": "Premier événement suspect (heure du journal)"},
             {"kind": "f", "ts": i["last_event_ts"], "text": f"Dernier événement rattaché, {i['event_count']} au total"}]
    for rec in store.audit_records(incident_id=i["incident_id"]):
        t = rec["record_type"]
        if t == "detection":
            items.append({"kind": "d", "ts": rec["timestamp"], "text": f"Détection, playbook {i['playbook']} déclenché"})
        elif t in ("detection_update", "playbook_update"):
            items.append({"kind": "d", "ts": rec["timestamp"], "text": rec["comment"]})
        elif t == "human_decision":
            items.append({"kind": "h", "ts": rec["timestamp"],
                          "text": f"Décision « {rec['decision']} » de {rec['human_operator_id']}"})
        elif t == "feedback":
            items.append({"kind": "h", "ts": rec["timestamp"],
                          "text": f"Retour « {rec['decision']} » de {rec['human_operator_id']}"})
    return items


# --------------------------------------------------------------------------- schémas SVG
def flow_map(incs: list[dict]) -> Markup:
    """Carte des flux : entités suspectes (gauche) vers ce qu'elles visent (droite)."""
    recent = incs[:8]
    if not recent:
        return Markup('<p class="muted">Aucun flux suspect pour l\'instant.</p>')
    srcs = list(dict.fromkeys(i["entity"] for i in recent))[:6]
    dsts = list(dict.fromkeys(target_of(i) for i in recent))[:5]
    sy = lambda n: 60 + n * (300 / max(1, len(srcs) - 1)) if len(srcs) > 1 else 210  # noqa: E731
    dy = lambda n: 70 + n * (280 / max(1, len(dsts) - 1)) if len(dsts) > 1 else 210  # noqa: E731
    parts = ['<svg viewBox="0 0 800 420" class="viz" role="img" aria-label="Carte des flux suspects">'
             '<text x="40" y="28" class="viz-cap">Entités suspectes</text>'
             '<text x="570" y="28" class="viz-cap">Ce qu\'elles visent</text>']
    for i in recent:
        if i["entity"] not in srcs or target_of(i) not in dsts:
            continue
        s, d = srcs.index(i["entity"]), dsts.index(target_of(i))
        w = 1.2 + min(3.0, math.log10(1 + i["event_count"]))
        parts.append(f'<path class="viz-flow" d="M210 {sy(s):.0f} C 400 {sy(s):.0f}, 420 {dy(d):.0f}, 580 {dy(d):.0f}" '
                     f'stroke="{sev_color(i)}" stroke-width="{w:.1f}" style="animation-duration:{1.8 - w * .2:.2f}s"/>')
    for n, e in enumerate(srcs):
        inc = next(i for i in recent if i["entity"] == e)
        parts.append(f'<circle cx="200" cy="{sy(n):.0f}" r="8" fill="{sev_color(inc)}"/>'
                     f'<text x="186" y="{sy(n) + 6:.0f}" class="viz-mono" text-anchor="end">{esc(e)}</text>')
    for n, d in enumerate(dsts):
        parts.append(f'<rect x="570" y="{dy(n) - 20:.0f}" width="210" height="40" rx="8" class="viz-box"/>'
                     f'<text x="675" y="{dy(n) + 6:.0f}" class="viz-mono" text-anchor="middle">{esc(d[:22])}</text>')
    return Markup("".join(parts) + "</svg>")


def day_timeline(incs: list[dict]) -> Markup:
    """Chronologie de la journée : une ligne par type d'attaque, un point par incident."""
    types = list(ATTACK_FR)
    W, L, top, row = 760, 150, 18, 58
    H = top + row * len(types) + 30
    parts = [f'<svg viewBox="0 0 {W} {H}" class="viz" role="img" aria-label="Incidents de la journée">']
    for h in range(0, 25, 3):
        x = L + h / 24 * (W - L - 10)
        parts.append(f'<line x1="{x:.0f}" x2="{x:.0f}" y1="{top - 6}" y2="{H - 26}" class="viz-grid"/>'
                     f'<text x="{x:.0f}" y="{H - 8}" class="viz-cap" text-anchor="middle">{h} h</text>')
    for r, t in enumerate(types):
        y = top + row * r + row / 2
        parts.append(f'<line x1="{L}" x2="{W - 10}" y1="{y:.0f}" y2="{y:.0f}" class="viz-row"/>'
                     f'<text x="{L - 12}" y="{y + 4:.0f}" class="viz-lbl" text-anchor="end">{esc(ATTACK_FR[t])}</text>')
        for i in incs:
            if i["attack_type"] != t or not i["first_event_ts"]:
                continue
            ts = parse_ts(i["first_event_ts"])
            x = L + (ts.hour + ts.minute / 60) / 24 * (W - L - 10)
            rad = 5 + min(9, 2.2 * math.log10(1 + i["event_count"]))
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.0f}" r="{rad:.1f}" fill="{sev_color(i)}" fill-opacity=".8" '
                         f'class="viz-dot"><title>{esc(i["incident_id"])} · {esc(i["entity"])} · {ts:%H:%M} · '
                         f'{i["event_count"]} événements</title></circle>')
    return Markup("".join(parts) + "</svg>")


def heatmap(incs: list[dict]) -> Markup:
    cells = {(t, h): 0 for t in ATTACK_FR for h in range(24)}
    for i in incs:
        if i["first_event_ts"]:
            cells[(i["attack_type"], parse_ts(i["first_event_ts"]).hour)] += 1
    peak = max(cells.values()) or 1
    out = ['<div class="hm"><b></b>'] + [f'<span class="hh">{h if h % 3 == 0 else ""}</span>' for h in range(24)]
    for t, label in ATTACK_FR.items():
        out.append(f"<b>{esc(label)}</b>")
        for h in range(24):
            v = cells[(t, h)] / peak
            out.append(f'<span title="{esc(label)}, {h} h : {cells[(t, h)]} incident(s)" '
                       f'style="--v:{0.06 + 0.94 * v:.2f}"></span>')
    return Markup("".join(out) + "</div>")


def position_gauge(md: dict) -> Markup:
    score, thr = md.get("score"), md.get("threshold")
    if score is None or thr is None or thr == 0:
        return Markup("")
    ratio = abs(score / thr) if score < 0 else 0.0
    left = 50 - min(46, 16 * math.log10(1 + ratio)) if score < thr else 50 + min(46, 20 * abs(score - thr) / abs(thr))
    return Markup(f'<div class="gauge"><span class="th"></span><span class="me" style="left:{left:.1f}%" '
                  f'title="score {esc(score)}"></span><span class="lab" style="left:0">anormal</span>'
                  f'<span class="lab" style="left:50%;transform:translateX(-50%)">seuil {esc(thr)}</span>'
                  f'<span class="lab" style="right:0">normal</span></div>')


def top_entities(incidents: list[dict], limit: int = 6) -> list[dict]:
    agg: dict[str, list] = {}
    for i in incidents:
        a = agg.setdefault(i["entity"], [0, i["severity"]])
        a[0] += i["event_count"]
        if SEV_RANK.get(i["severity"], 9) < SEV_RANK.get(a[1], 9):
            a[1] = i["severity"]
    top = sorted(agg.items(), key=lambda kv: -kv[1][0])[:limit]
    peak = top[0][1][0] if top else 1
    return [{"entity": e, "n": n, "sev": sv, "width": 100 * n / peak, "color": SEV_VAR.get(sv, "var(--t-light)")}
            for e, (n, sv) in top]
