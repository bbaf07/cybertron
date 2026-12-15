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
from zoneinfo import ZoneInfo

from ..features import FEATURE_LABELS
from ..playbooks import PENDING
from ..report import ATTACK_FR

PARIS = ZoneInfo("Europe/Paris")  # affichage en heure locale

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
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(PARIS)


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


# Recommandations CyberTron vers le client : comment eviter / corriger chaque type d'attaque.
REMEDIATION = {
    "sql_injection": {
        "intro": "Empecher l'execution de code SQL injecte via les champs de saisie.",
        "items": [
            "Utiliser des requetes preparees (parametrees) : jamais de concatenation de chaines SQL.",
            "Valider et filtrer toutes les entrees (type, longueur, format attendu).",
            "Donner au compte base de donnees le strict minimum de droits (moindre privilege).",
            "Passer par un ORM ou des procedures stockees sures.",
            "Ne jamais renvoyer au client les messages d'erreur SQL detailles.",
        ],
    },
    "xss_reflected": {
        "intro": "Empecher l'injection de script dans les pages renvoyees au navigateur.",
        "items": [
            "Echapper systematiquement les sorties (encodage adapte au contexte HTML/JS/URL).",
            "Valider et assainir les entrees utilisateur.",
            "Activer une politique de securite du contenu (CSP) stricte.",
            "Marquer les cookies de session en HttpOnly et SameSite.",
            "Utiliser un framework qui echappe les sorties par defaut.",
        ],
    },
    "file_inclusion": {
        "intro": "Empecher l'inclusion ou la lecture de fichiers arbitraires sur le serveur.",
        "items": [
            "Ne jamais construire un chemin de fichier a partir d'une entree utilisateur.",
            "Utiliser une liste blanche des pages / fichiers autorises.",
            "Neutraliser les sequences de traversee de repertoire (../).",
            "Desactiver l'inclusion de fichiers distants (allow_url_include / allow_url_fopen en PHP).",
            "Restreindre les droits du serveur web aux seuls dossiers necessaires.",
        ],
    },
    "brute_force": {
        "intro": "Empecher la decouverte de mots de passe par essais repetes.",
        "items": [
            "Limiter le nombre de tentatives (rate limiting) et verrouiller apres plusieurs echecs.",
            "Imposer des mots de passe forts et l'authentification a deux facteurs (2FA).",
            "Ajouter un CAPTCHA au-dela d'un seuil de tentatives.",
            "Surveiller et alerter sur les pics de connexions echouees.",
            "Bannir les adresses IP abusives (ce que CyberTron fait automatiquement).",
        ],
    },
    "web_anomaly": {
        "intro": "Trafic inhabituel sans signature connue (possible attaque zero-day).",
        "items": [
            "Maintenir l'application et ses dependances a jour (correctifs de securite).",
            "Appliquer le principe du moindre privilege partout.",
            "Reduire la surface exposee : desactiver les services et pages inutiles.",
            "Journaliser et surveiller en continu (ce que CyberTron assure).",
            "Revoir regulierement les acces et les regles d'alerte.",
        ],
    },
    "privilege_abuse": {
        "intro": "Un compte utilise des droits au-dela de son role legitime.",
        "items": [
            "Appliquer le moindre privilege et separer clairement les roles.",
            "Revoir regulierement les comptes et leurs droits.",
            "Tracer toutes les actions sensibles dans le journal d'audit.",
            "Alerter sur toute elevation de privilege anormale.",
        ],
    },
    "abnormal_traffic": {
        "intro": "Volume ou motif de trafic anormal vers le service.",
        "items": [
            "Mettre en place un filtrage et une limitation de debit (rate limiting).",
            "Surveiller les volumes et les motifs inhabituels.",
            "Bloquer les sources abusives.",
            "Garder les systemes a jour et durcis.",
        ],
    },
}

_REMEDIATION_DEFAUT = {
    "intro": "Bonnes pratiques generales pour reduire le risque de ce type d'attaque.",
    "items": [
        "Valider et assainir toutes les entrees utilisateur.",
        "Appliquer le principe du moindre privilege.",
        "Maintenir l'application et ses dependances a jour.",
        "Journaliser et surveiller en continu (ce que CyberTron assure).",
    ],
}


def advice(kind: str) -> dict:
    """Recommandations a destination du client pour eviter l'attaque de ce type."""
    base = REMEDIATION.get(kind, _REMEDIATION_DEFAUT)
    return {"title": ATTACK_FR.get(kind, kind), "intro": base["intro"], "items": base["items"]}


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


# --------------------------------------------------------------------------- graphiques du tableau de bord
# Tous en SVG ou HTML générés ici : aucune bibliothèque JavaScript, rien à télécharger (fonctionne hors ligne),
# couleurs prises dans les variables CSS du thème (clair ou sombre).

STATUS_VAR = {"AUTO_EXECUTED": "var(--primary)", PENDING: "var(--purple)", "EXECUTED": "var(--teal)",
              "REJECTED": "var(--t-light)", "ESCALATED": "var(--orange)"}
ATTACK_VAR = ["var(--danger)", "var(--orange)", "var(--warning)", "var(--purple)", "var(--info)", "var(--teal)"]


def _smooth(points: list[tuple[float, float]]) -> str:
    """Courbe lissée (Catmull-Rom convertie en Bézier) passant par tous les points."""
    if len(points) < 2:
        return ""
    d = [f"M{points[0][0]:.1f} {points[0][1]:.1f}"]
    for n in range(len(points) - 1):
        p0 = points[max(0, n - 1)]
        p1, p2 = points[n], points[n + 1]
        p3 = points[min(len(points) - 1, n + 2)]
        lo, hi = min(p1[1], p2[1]), max(p1[1], p2[1])  # pas de dépassement : la courbe ne passe jamais sous zéro
        c1 = (p1[0] + (p2[0] - p0[0]) / 6, min(hi, max(lo, p1[1] + (p2[1] - p0[1]) / 6)))
        c2 = (p2[0] - (p3[0] - p1[0]) / 6, min(hi, max(lo, p2[1] - (p3[1] - p1[1]) / 6)))
        d.append(f"C{c1[0]:.1f} {c1[1]:.1f} {c2[0]:.1f} {c2[1]:.1f} {p2[0]:.1f} {p2[1]:.1f}")
    return " ".join(d)


def activity_chart(incs: list[dict]) -> Markup:
    """Courbe d'activité : incidents par heure de la journée (aire) et incidents graves (ligne)."""
    allh, grave = [0] * 24, [0] * 24
    for i in incs:
        if i.get("first_event_ts"):
            h = parse_ts(i["first_event_ts"]).hour
            allh[h] += 1
            if i["severity"] in ("Critique", "Élevé"):
                grave[h] += 1
    if not any(allh):
        return Markup('<p class="muted chart-empty">La courbe apparaîtra dès les premiers incidents.</p>')
    W, H, L, R, T, B = 760, 260, 34, 12, 30, 28
    peak = max(allh)
    step = max(1, math.ceil(peak / 4))
    top = step * 4
    x = lambda h: L + h * (W - L - R) / 23  # noqa: E731
    y = lambda v: T + (1 - v / top) * (H - T - B)  # noqa: E731
    parts = [f'<svg viewBox="0 0 {W} {H}" class="viz chart-anim" role="img" aria-label="Incidents par heure">'
             '<defs><linearGradient id="gArea" x1="0" y1="0" x2="0" y2="1">'
             '<stop offset="0" stop-color="var(--primary)" stop-opacity=".22"/>'
             '<stop offset="1" stop-color="var(--primary)" stop-opacity="0"/></linearGradient></defs>']
    for k in range(5):
        v = step * k
        parts.append(f'<line x1="{L}" x2="{W - R}" y1="{y(v):.1f}" y2="{y(v):.1f}" class="viz-grid"/>'
                     f'<text x="{L - 8}" y="{y(v) + 4:.1f}" class="viz-cap" text-anchor="end">{v}</text>')
    for h in range(0, 24, 3):
        parts.append(f'<text x="{x(h):.1f}" y="{H - 8}" class="viz-cap" text-anchor="middle">{h} h</text>')
    pts = [(x(h), y(v)) for h, v in enumerate(allh)]
    line = _smooth(pts)
    parts.append(f'<path d="{line} L{x(23):.1f} {y(0):.1f} L{x(0):.1f} {y(0):.1f} Z" fill="url(#gArea)" class="area-in"/>')
    parts.append(f'<path d="{line}" class="line-draw" pathLength="1" fill="none" stroke="var(--primary)" stroke-width="2"/>')
    parts.append(f'<path d="{_smooth([(x(h), y(v)) for h, v in enumerate(grave)])}" class="line-dash" '
                 'fill="none" stroke="var(--danger)" stroke-width="1.6" stroke-dasharray="5 4"/>')
    hmax = allh.index(peak)
    parts.append(f'<circle cx="{x(hmax):.1f}" cy="{y(peak):.1f}" r="5" fill="var(--primary)" class="peak-dot"/>'
                 f'<text x="{x(hmax):.1f}" y="{y(peak) - 12:.1f}" class="viz-lbl peak-lbl" text-anchor="middle">pic : {peak}</text>')
    for h in range(24):  # zones de survol : une info-bulle par heure
        parts.append(f'<rect x="{x(h) - 13:.1f}" y="{T}" width="26" height="{H - T - B}" class="hover-col">'
                     f'<title>{h} h : {allh[h]} incident(s), dont {grave[h]} grave(s)</title></rect>')
    return Markup("".join(parts) + "</svg>")


def donut(segments: list[tuple[str, int, str]], center_value, center_label: str, aria: str) -> Markup:
    """Anneau animé ; segments = (libellé, valeur, couleur CSS)."""
    total = sum(v for _, v, _ in segments)
    r, sw = 64, 20
    c = 2 * math.pi * r
    parts = [f'<div class="donut-wrap"><svg viewBox="0 0 180 180" class="donut" role="img" aria-label="{esc(aria)}">'
             f'<circle cx="90" cy="90" r="{r}" fill="none" stroke="var(--bg-muted)" stroke-width="{sw}"/>']
    start = -90.0
    for label, v, color in segments:
        if not v or not total:
            continue
        length = c * v / total
        gap = 2.5 if len([s for s in segments if s[1]]) > 1 else 0
        parts.append(f'<circle cx="90" cy="90" r="{r}" fill="none" stroke="{color}" stroke-width="{sw}" '
                     f'stroke-dasharray="{max(0.1, length - gap):.2f} {c:.2f}" transform="rotate({start:.2f} 90 90)" '
                     f'class="donut-seg" style="--len:{max(0.1, length - gap):.2f};--c:{c:.2f}">'
                     f'<title>{esc(label)} : {v} ({100 * v / total:.0f} %)</title></circle>')
        start += 360 * v / total
    parts.append(f'<text x="90" y="88" text-anchor="middle" class="donut-val" data-count="{esc(center_value)}">{esc(center_value)}</text>'
                 f'<text x="90" y="110" text-anchor="middle" class="viz-cap">{esc(center_label)}</text></svg>'
                 '<ul class="donut-legend">')
    for label, v, color in segments:
        share = f"{100 * v / total:.0f} %" if total else "–"
        parts.append(f'<li><i style="background:{color}"></i><span>{esc(label)}</span><b>{v}</b><small>{share}</small></li>')
    return Markup("".join(parts) + "</ul></div>")


def severity_donut(counts: dict, total: int) -> Markup:
    return donut([(s, counts.get(s, 0), SEV_VAR[s]) for s in SEV_ORDER], total, "incidents", "Répartition par gravité")


def status_donut(incs: list[dict]) -> Markup:
    counts = {k: 0 for k in STATUS}
    for i in incs:
        counts[i["status"]] = counts.get(i["status"], 0) + 1
    auto = counts.get("AUTO_EXECUTED", 0) + counts.get("EXECUTED", 0)
    rate = f"{100 * auto / len(incs):.0f} %" if incs else "–"
    return donut([(STATUS[k][0], counts.get(k, 0), STATUS_VAR[k]) for k in STATUS], rate, "traités sans attente",
                 "Décisions de l'agent")


def attack_bars(incs: list[dict]) -> Markup:
    """Barres horizontales : nombre d'incidents par type d'attaque."""
    n = {t: 0 for t in ATTACK_FR}
    for i in incs:
        n[i["attack_type"]] = n.get(i["attack_type"], 0) + 1
    rows = sorted(n.items(), key=lambda kv: -kv[1])
    peak = max([v for _, v in rows] + [1])
    out = ['<ul class="hbars">']
    for k, (t, v) in enumerate(rows):
        color = ATTACK_VAR[list(ATTACK_FR).index(t) % len(ATTACK_VAR)] if t in ATTACK_FR else "var(--t-light)"
        out.append(f'<li style="--d:{k * 70}ms"><span class="hb-label">{esc(ATTACK_FR.get(t, t))}</span>'
                   f'<span class="hb-track"><i style="width:{100 * v / peak:.1f}%;background:{color}"></i></span>'
                   f'<b>{v}</b></li>')
    return Markup("".join(out) + "</ul>")


def perf_bars(ba) -> Markup:
    """Avant / après l'adaptation du modèle : précision, rappel, faux positifs."""
    if not ba:
        return Markup('<p class="muted chart-empty">Aucune mesure : lancez une évaluation dans Analyse.</p>')
    before, after = ba
    out = ['<ul class="pbars">']
    for k, (key, label, better) in enumerate((("precision", "Précision", "haut"), ("recall", "Rappel", "haut"),
                                              ("false_positive_rate", "Faux positifs", "bas"))):
        b, a = before.get(key), after.get(key)
        if a is None:
            continue
        good = b is None or (a >= b if better == "haut" else a <= b)
        out.append(f'<li style="--d:{k * 90}ms"><div class="pb-head"><span>{label}</span>'
                   f'<b class="{"up" if good else "down"}">{pct(a)}</b></div>'
                   f'<div class="pb-row"><small>avant</small><span class="hb-track"><i class="before" style="width:{100 * (b or 0):.1f}%"></i></span><em>{pct(b)}</em></div>'
                   f'<div class="pb-row"><small>après</small><span class="hb-track"><i style="width:{100 * a:.1f}%"></i></span><em>{pct(a)}</em></div></li>')
    return Markup("".join(out) + '</ul><p class="muted note">Objectif : précision et rappel hauts, faux positifs bas.</p>')


def pipeline_schema(stats: dict) -> Markup:
    """Schéma animé du parcours d'une requête : de l'attaquant au serveur protégé, avec les chiffres en direct."""
    nodes = [  # x, titre, sous-titre, chiffre, libellé du chiffre, couleur
        (70, "Trafic entrant", "VM1 · Internet", stats["logs"], "journaux lus", "var(--info)"),
        (250, "Signatures", "Suricata · règles", stats["sig"], "attaques connues", "var(--orange)"),
        (430, "IA", "One-Class SVM", stats["ml"], "anomalies", "var(--purple)"),
        (610, "Décision", "playbook gradué", stats["pending"], "à valider", "var(--warning)"),
        (790, "Riposte", "blocage nftables", stats["blocked"], "ripostes", "var(--danger)"),
    ]
    parts = ['<svg viewBox="0 52 1000 196" class="viz pipeline" role="img" aria-label="Parcours d\'une requête dans CyberTron">'
             '<defs><filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3" result="b"/>'
             '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'
             '<linearGradient id="gWire" x1="0" x2="1"><stop offset="0" stop-color="var(--info)"/>'
             '<stop offset="1" stop-color="var(--primary)"/></linearGradient></defs>'
             '<path d="M70 95 H930" class="wire" />'
             '<path d="M70 95 H930" class="wire-flow" />']
    # paquets : légitimes (vers le serveur) et malveillants (arrêtés à la riposte)
    for k in range(4):
        parts.append(f'<circle r="5" class="pkt ok" filter="url(#glow)"><animateMotion dur="5s" begin="{k * 1.25}s" '
                     'repeatCount="indefinite" path="M70 95 H930"/></circle>')
    for k in range(3):
        parts.append(f'<circle r="6" class="pkt bad" filter="url(#glow)"><animateMotion dur="4.2s" begin="{0.6 + k * 1.4}s" '
                     'repeatCount="indefinite" keyPoints="0;1;1" keyTimes="0;.8;1" calcMode="linear" path="M70 95 H790"/>'
                     f'<animate attributeName="opacity" values="1;1;0" keyTimes="0;.8;1" dur="4.2s" begin="{0.6 + k * 1.4}s" '
                     'repeatCount="indefinite"/></circle>')
    for x, title, sub, value, unit, color in nodes:
        parts.append(f'<g class="node" style="--c:{color}"><circle cx="{x}" cy="95" r="30" class="node-halo"/>'
                     f'<circle cx="{x}" cy="95" r="22" class="node-core"/>'
                     f'<text x="{x}" y="101" text-anchor="middle" class="node-val" data-count="{value}">{value}</text>'
                     f'<text x="{x}" y="150" text-anchor="middle" class="node-title">{esc(title)}</text>'
                     f'<text x="{x}" y="168" text-anchor="middle" class="viz-cap">{esc(sub)}</text>'
                     f'<text x="{x}" y="186" text-anchor="middle" class="node-unit">{esc(unit)}</text></g>')
    # serveur protégé
    parts.append('<g class="server"><rect x="890" y="55" width="80" height="80" rx="14" class="server-box"/>'
                 '<path d="M930 72l16 6v12c0 10-7 16-16 18-9-2-16-8-16-18V78z" class="server-shield"/>'
                 '<path d="m923 92 5 5 10-10" class="server-check"/>'
                 '<text x="930" y="150" text-anchor="middle" class="node-title">Serveur web</text>'
                 '<text x="930" y="168" text-anchor="middle" class="viz-cap">VM3 · DVWA protégé</text></g>')
    # audit sous la chaîne
    parts.append(f'<path d="M430 125 V215 H790 V125" class="wire thin"/><path d="M610 125 V215" class="wire thin"/>'
                 f'<rect x="520" y="200" width="180" height="30" rx="15" class="audit-pill"/>'
                 f'<text x="610" y="220" text-anchor="middle" class="viz-lbl">Audit scellé · {stats["audit"]} entrées</text>')
    parts.append('<g class="legend-pkts"><circle cx="40" cy="232" r="5" class="pkt ok"/><text x="52" y="236" class="viz-cap">requête légitime</text>'
                 '<circle cx="170" cy="232" r="5" class="pkt bad"/><text x="182" y="236" class="viz-cap">attaque bloquée</text></g>')
    return Markup("".join(parts) + "</svg>")
