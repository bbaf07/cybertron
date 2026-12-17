"""Routes de l'interface web : pages Adminator, actions des analystes, API JSON, exports et administration."""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify, redirect, render_template, request,
                   session, url_for)

from .. import auth, dvwa
from ..config import PROJECT_ROOT
from ..connector import read_status
from ..injection import ScenarioError, inject, scenarios_from_config
from ..labnet import lab_networks
from ..ml import read_registry
from ..parser import read_jsonl
from ..pdf import markdown_to_pdf, table_to_pdf
from ..pipeline import evaluate
from ..playbooks import AUTO_EXECUTED, PENDING
from ..report import ATTACK_FR, export_audit, incident_report, summary_report
from . import present as P

bp = Blueprint("web", __name__)
LIVE_STEP = {"Lente": 60, "Normale": 160, "Rapide": 450}


def hub():
    return current_app.config["HUB"]


def incidents() -> list[dict]:
    """Liste des incidents, lue une seule fois par requête."""
    if not hasattr(g, "_incidents"):
        g._incidents = hub().store.list_incidents()
    return g._incidents


# --------------------------------------------------------------------------- navigation et notifications
NAV = [
    ("Supervision", [("web.control", "Contrôle", "grid"), ("web.investigation", "Enquête", "search"),
                     ("web.analysis", "Analyse", "chart"), ("web.audit", "Audit", "shield"), ("web.feedback", "Feedback", "message")]),
    ("Rapports", [("web.reports", "Rapports PDF", "file")]),
    ("Système", [("web.system", "État du système", "cpu")]),
    ("Administration", [("web.admin_users", "Utilisateurs et rôles", "users")]),
]


def nav_for(role: str | None, endpoint: str | None) -> list[dict]:
    pending = sum(1 for i in incidents() if i["status"] == PENDING)
    out = []
    for label, items in NAV:
        if label == "Administration" and role != "admin":
            continue
        out.append({"label": label, "items": [
            {"text": text, "href": url_for(ep), "icon": icon, "active": ep == endpoint,
             "badge": pending if ep == "web.investigation" and pending else None} for ep, text, icon in items]})
    return out


def notifications_for(h) -> dict:
    opened = [i for i in P.ordered(incidents()) if i["status"] in (PENDING, AUTO_EXECUTED)]
    return {"pending_count": len(opened), "notifs": opened[:5]}


# --------------------------------------------------------------------------- accès
PUBLIC = {"web.signin", "web.signup", "web.healthz", "web.set_lang", "static"}


@bp.before_request
def _identify():
    g.user = g.role = None
    name = session.get("user")
    if name:
        role = auth.role_of(hub().cfg, name)       # relu à chaque requête : un changement de rôle vaut tout de suite
        if role:
            g.user, g.role = name, role
        else:
            session.pop("user", None)
    if request.endpoint in PUBLIC or g.user:
        return None
    if request.path.startswith(("/api/", "/actions/")):
        return jsonify(error="Connexion requise."), 401
    return redirect(url_for("web.signin", next=request.full_path.rstrip("?")))


def wants_json() -> bool:
    return request.is_json or request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "fetch"


def deny(message: str, back: str):
    if wants_json():
        return jsonify(error=message), 403
    flash(message, "danger")
    return redirect(back)


def analyst_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not auth.can_analyze(g.role):
            return deny("Action réservée aux analystes : demandez à un administrateur de vous donner ce rôle.",
                        safe_next(request.form.get("back"), url_for("web.control")))
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if g.role != "admin":
            if request.method == "GET":
                abort(403)
            return deny("Action réservée aux administrateurs.", url_for("web.control"))
        return fn(*a, **kw)
    return wrapper


def safe_next(target: str | None, default: str) -> str:
    """Redirection interne seulement (jamais vers un autre site)."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return default


def page(template: str, active: str, crumbs: list[str], **ctx):
    return render_template(template, crumbs=crumbs, page_active=active, **ctx)


@bp.app_errorhandler(403)
def _forbidden(e):
    return render_template("error.html", code=403, title="Accès refusé",
                           text="Cette page est réservée aux administrateurs.", crumbs=["Erreur"]), 403


@bp.app_errorhandler(404)
def _missing(e):
    return render_template("error.html", code=404, title="Page introuvable",
                           text="Ce lien ne mène nulle part. Revenez au tableau de bord.", crumbs=["Erreur"]), 404


@bp.app_errorhandler(400)
def _bad(e):
    return render_template("error.html", code=400, title="Requête refusée",
                           text=getattr(e, "description", "Requête invalide."), crumbs=["Erreur"]), 400


@bp.route("/healthz")
def healthz():
    return jsonify(ok=True)


# --------------------------------------------------------------------------- connexion et inscription
def _login(name: str) -> None:
    session.clear()
    session["user"] = name
    session["csrf"] = secrets.token_urlsafe(24)
    session.permanent = True


def _signup_open(cfg: dict) -> bool:
    return bool(cfg.get("web", {}).get("allow_signup", True)) or not auth.has_accounts(cfg)


@bp.route("/signin", methods=["GET", "POST"])
def signin():
    h = hub()
    if g.user:
        return redirect(url_for("web.control"))
    nxt = safe_next(request.values.get("next"), url_for("web.control"))
    if not auth.has_accounts(h.cfg):
        flash("Aucun compte pour l'instant : créez le premier, il sera administrateur.", "info")
        return redirect(url_for("web.signup"))
    if request.method == "POST":
        try:
            who = auth.authenticate(h.cfg, request.form.get("username", ""), request.form.get("password", ""), h.store)
        except PermissionError as exc:
            flash(str(exc), "danger")
        else:
            if who:
                _login(who)
                return redirect(nxt)
            flash("Identifiant ou mot de passe incorrect.", "danger")
    return render_template("signin.html", next=nxt, signup_open=_signup_open(h.cfg))


@bp.route("/signup", methods=["GET", "POST"])
def signup():
    h = hub()
    if g.user:
        return redirect(url_for("web.control"))
    if not _signup_open(h.cfg):
        abort(404)
    first = not auth.has_accounts(h.cfg)
    if request.method == "POST":
        try:
            name, role = auth.register(h.cfg, request.form.get("username", ""), request.form.get("password", ""), h.store)
        except ValueError as exc:
            flash(str(exc), "danger")
        else:
            _login(name)
            flash("Compte créé : vous êtes administrateur." if role == "admin" else
                  "Compte créé. Vous pouvez tout consulter ; un administrateur peut vous donner le rôle d'analyste.",
                  "success")
            return redirect(url_for("web.control"))
    return render_template("signup.html", first=first, min_length=auth.MIN_PASSWORD_LENGTH)


@bp.route("/signout", methods=["POST"])
def signout():
    if g.user:
        auth.record_logout(hub().store, g.user)
    session.clear()
    return redirect(url_for("web.signin"))


@bp.route("/lang/<code>")
def set_lang(code: str):
    """Bascule français / anglais : mémorisée un an dans un cookie, puis retour à la même page."""
    from .i18n import COOKIE, LANGS
    if code not in LANGS:
        abort(404)
    resp = redirect(safe_next(request.args.get("next"), url_for("web.index")))
    resp.set_cookie(COOKIE, code, max_age=365 * 24 * 3600, samesite="Lax", httponly=True)
    return resp


@bp.route("/")
def index():
    return redirect(url_for("web.control"))


# --------------------------------------------------------------------------- Contrôle
def _stream_info(agent) -> dict:
    total = len(agent.stream_lines)
    last_ts = ""
    if 0 < agent.stream_pos <= total:
        try:
            last_ts = json.loads(agent.stream_lines[agent.stream_pos - 1]).get("timestamp", "")[11:19]
        except (ValueError, AttributeError):
            last_ts = ""
    return {"pos": agent.stream_pos, "total": total, "pct": 100 * agent.stream_pos / total if total else 0,
            "last_ts": last_ts, "done": agent.stream_pos >= total}


@bp.route("/control")
def control():
    h = hub()
    incs = incidents()
    k = P.kpis(h.store, incs)
    flt = request.args.get("f", "all")
    queue = P.ordered(incs)
    shown = [i for i in queue if flt == "all" or (flt == "pending" and i["status"] == PENDING)
             or (flt == "critical" and i["severity"] == "Critique")]
    focus = next((i for i in incs if i["incident_id"] == request.args.get("inc")), None) or (queue[0] if queue else None)
    agent = h.agent
    if 0 < agent.stream_pos:
        raws = []
        for line in agent.stream_lines[max(0, agent.stream_pos - 7): agent.stream_pos]:
            try:
                raws.append(json.loads(line))
            except ValueError:
                continue
        log_src = "Dernières lignes ingérées"
    else:
        raws = [i["raw_log"] for i in sorted(incs, key=lambda i: i["first_event_ts"] or "")[-7:] if i.get("raw_log")]
        log_src = "Journal d'origine des derniers incidents"
    scenarios = None
    if auth.can_analyze(g.role):
        try:
            scenarios = scenarios_from_config(h.cfg).scenarios
        except ScenarioError as exc:
            flash(str(exc), "danger")
    counts = {s: sum(1 for i in incs if i["severity"] == s) for s in P.SEV_ORDER}
    pipe = {"logs": agent.stream_pos, "sig": sum(1 for i in incs if i.get("detector") == "signature"),
            "ml": sum(1 for i in incs if i.get("detector") != "signature"), "pending": k["pending"],
            "blocked": sum(1 for i in incs if i["status"] in ("AUTO_EXECUTED", "EXECUTED")),
            "audit": h.store.audit_count()}
    ba = P.before_after(h.store)
    charts = {"pipeline": P.pipeline_schema(pipe), "activity": P.activity_chart(incs),
              "severity": P.severity_donut(counts, len(incs)), "status": P.status_donut(incs),
              "attacks": P.attack_bars(incs), "perf": P.perf_bars(ba)}
    return page("control.html", "control", ["Supervision", "Contrôle"], k=k, ba=ba, charts=charts, shown=shown[:200],
                total_shown=len(shown), flt=flt, focus=focus, score=P.score_of(h.store, focus) if focus else {},
                flow=P.flow_map(sorted(incs, key=lambda i: i["detected_at"] or "", reverse=True)),
                log=[P.log_line(r) for r in raws], log_src=log_src, stream=_stream_info(agent),
                scenarios=scenarios, demos=dvwa.DEMOS, attacker=dvwa.ATTACKER, counts=counts, total=len(incs),
                speeds=list(LIVE_STEP), no_model=agent.detector is None)


@bp.route("/actions/stream", methods=["POST"])
@analyst_required
def stream_step():
    """Fait avancer la journée simulée (lecture en direct, lot manuel, tout ingérer)."""
    h = hub()
    data = request.get_json(silent=True) or {}
    agent = h.agent
    with h.lock:
        remaining = len(agent.stream_lines) - agent.stream_pos
        if data.get("op") == "all":
            n = remaining
        else:
            n = min(remaining, max(1, min(int(data.get("n") or 160), 5000)))
        lines = agent.stream_lines[agent.stream_pos: agent.stream_pos + n]
        agent.stream_pos += len(lines)
        created = agent.ingest_lines(lines) if lines else []
    return jsonify(ingested=len(lines), created=[{"id": c["incident_id"], "entity": c["entity"], "severity": c["severity"],
                                                   "type": ATTACK_FR.get(c["attack_type"], c["attack_type"])} for c in created],
                   **_stream_info(agent))


@bp.route("/actions/inject", methods=["POST"])
@analyst_required
def action_inject():
    h = hub()
    back = safe_next(request.form.get("back"), url_for("web.control") + "#inject")
    agent = h.agent
    try:
        book = scenarios_from_config(h.cfg)
        start = None
        if agent.stream_pos:        # juste après le dernier journal ingéré : l'attaque s'inscrit dans la journée
            try:
                last = json.loads(agent.stream_lines[agent.stream_pos - 1])["timestamp"]
                start = datetime.fromisoformat(last.replace("Z", "+00:00")) + timedelta(seconds=30)
            except (ValueError, KeyError, TypeError):
                start = None
        scen = request.form.get("scenario", "")
        events = book.generate(scen, ip=request.form.get("ip", "").strip() or None,
                               user=request.form.get("user", "").strip() or None,
                               intensity=float(request.form.get("intensity") or 1.0), start=start)
        with h.lock:
            res = inject(agent, [json.dumps(e) for e in events], g.user, f"scénario {scen} (tableau de bord)")
    except (ScenarioError, ValueError) as exc:
        flash(str(exc), "danger")
        return redirect(back)
    flash(f"{res['lines']} événement(s) injecté(s), {len(set(res['incidents']))} incident(s) ouvert(s).", "success")
    if res["incidents"]:
        return redirect(url_for("web.investigation", inc=res["incidents"][0]) + "#dossier")
    return redirect(back)


@bp.route("/actions/dvwa", methods=["POST"])
@analyst_required
def action_dvwa():
    h = hub()
    agent = h.agent
    back = safe_next(request.form.get("back"), url_for("web.control") + "#dvwa")
    kind = request.form.get("demo", "")
    try:
        lines = dvwa.demo_lines(kind, ip=request.form.get("ip", "").strip() or dvwa.ATTACKER)
        with h.lock:
            res = inject(agent, lines, g.user, f"démo DVWA {kind} (tableau de bord)", networks=lab_networks(h.cfg))
    except (ValueError, ScenarioError) as exc:
        flash(str(exc), "danger")
        return redirect(back)
    msg = (f"{res['lines']} requête(s) rejouée(s), {len(set(res['incidents']))} incident(s) ouvert(s)"
           + (f", {len(res['refused'])} refusée(s) (IP hors labo)" if res["refused"] else "") + ".")
    if not res["incidents"] and not res["refused"]:
        msg += " Rien de nouveau : un incident du même type est déjà ouvert pour cette IP."
    web_model = bool(agent.detector and "http" in agent.detector.models)
    if kind in ("demo", "scan", "lfi", "atypique") and not web_model:
        msg += (" Modèle web non entraîné : les attaques inconnues ne peuvent pas être vues "
                "(ecouter --collecter, puis train --depuis-reels, puis relancer le serveur).")
    flash(msg, "success")
    if res["incidents"]:
        return redirect(url_for("web.investigation", inc=res["incidents"][0]) + "#dossier")
    return redirect(back)


# --------------------------------------------------------------------------- Enquête
@bp.route("/investigation")
def investigation():
    h = hub()
    incs = incidents()
    flt = request.args.get("f", "all")
    queue = P.ordered(incs)
    shown = [i for i in queue if flt == "all" or (flt == "pending" and i["status"] == PENDING)
             or (flt == "critical" and i["severity"] == "Critique")]
    focus = next((i for i in incs if i["incident_id"] == request.args.get("inc")), None) or (queue[0] if queue else None)
    ctx = {"shown": shown[:60], "total_shown": len(shown), "flt": flt, "focus": focus, "k": P.kpis(h.store, incs)}
    if focus:
        md = P.score_of(h.store, focus)
        pb = h.agent.playbooks.playbooks.get(focus["playbook"]) or {"name": focus["playbook"], "action": focus["action_proposed"]}
        held = [s for s in pb.get("steps", []) if s.get("requires_human")]
        decided = [x for x in incs if x["decided_at"]][:25]
        ctx.update(
            md=md, pb=pb, chain=P.chain_steps(h.agent, h.store, focus, md), tl=P.timeline_items(h.store, focus),
            gauge=P.position_gauge(md), rows=P.key_var_rows(focus), checks=P.checks(focus),
            tickets=[t for t in h.store.tickets() if t["incident_id"] == focus["incident_id"]],
            sent=h.store.notifications(focus["incident_id"]),
            decisions=h.agent.playbooks.decisions(focus["playbook"]) if focus["status"] == PENDING else {},
            locked=("La quarantaine reste verrouillée" if held and all(x["action"] == "quarantine" for x in held)
                    else "L'alerte est affichée ; les étapes soumises à validation restent verrouillées"),
            decided=[{**x, "delay": P.fmt_delay((P.parse_ts(x["decided_at"]) - P.parse_ts(x["detected_at"])).total_seconds())}
                     for x in decided],
            raw_json=json.dumps(focus["raw_log"], indent=2, ensure_ascii=False),
            real=h.agent.responder.describe() if h.agent.responder else None)
    return page("investigation.html", "investigation", ["Supervision", "Enquête"], **ctx)


@bp.route("/actions/decide/<incident_id>", methods=["POST"])
@analyst_required
def action_decide(incident_id):
    h = hub()
    back = url_for("web.investigation", inc=incident_id) + "#dossier"
    try:
        with h.lock:
            h.agent.human_decision(incident_id, request.form.get("decision", ""), g.user, request.form.get("comment", ""))
    except ValueError as exc:
        msg = str(exc)
        if "Justification" in msg:
            msg = "Ajoutez une justification avant d'enregistrer."
        flash(msg, "danger")
    except KeyError:
        abort(404)
    else:
        flash("Décision enregistrée et scellée dans le journal d'audit.", "success")
    return redirect(back)


# --------------------------------------------------------------------------- Analyse
@bp.route("/analysis")
def analysis():
    h = hub()
    incs = incidents()
    store = h.store
    pending_fb = store.pending_feedback()
    counts: dict[str, int] = {}
    for fb in pending_fb:
        counts[fb["label"]] = counts.get(fb["label"], 0) + 1
    reg = read_registry(h.cfg["paths"]["models_dir"]) or []
    test_path = Path(h.cfg["paths"]["data_dir"]) / "test_day.jsonl"
    evals = store.evaluations()
    return page("analysis.html", "analysis", ["Supervision", "Analyse"], ba=P.before_after(store), k=P.kpis(store, incs),
                timeline=P.day_timeline(incs), heat=P.heatmap(incs), top=P.top_entities(incs),
                unlabeled=[i for i in incs if not i["feedback_label"] and i["status"] != "REJECTED"],
                buffer=counts, has_buffer=bool(pending_fb), can_retrain=bool(pending_fb) and h.agent.detector is not None,
                can_measure=h.agent.detector is not None and test_path.exists(),
                evals=[{"when": P.short_ts(e["created_at"]), "name": e["name"], "v": e["model_version"],
                        "recall": P.pct(e["metrics"].get("recall")), "fpr": P.pct(e["metrics"].get("false_positive_rate")),
                        "prec": P.pct(e["metrics"].get("precision")), "lat": e["metrics"].get("latency_ms_mean")}
                       for e in reversed(evals)],
                registry=[{"v": r["version"], "algo": r.get("algorithm", ""), "at": P.short_ts(r["trained_at"]),
                           "status": r.get("status", "promu"), "why": (r.get("promotion") or {}).get("reason", ""),
                           "fb": sum(r["feedback_normals"].values()), "fn": sum(r["feedback_attacks"].values())}
                          for r in reversed(reg)])


@bp.route("/actions/label", methods=["POST"])
@analyst_required
def action_label():
    h = hub()
    back = url_for("web.analysis") + "#adaptation"
    try:
        with h.lock:
            h.agent.label_incident(request.form.get("incident", ""), request.form.get("label", ""), g.user,
                                   request.form.get("comment", ""))
    except (ValueError, KeyError) as exc:
        flash(str(exc), "danger")
    else:
        flash("Retour ajouté au buffer de réentraînement.", "success")
    return redirect(back)


@bp.route("/actions/missed", methods=["POST"])
@analyst_required
def action_missed():
    h = hub()
    lines = [ln for ln in request.form.get("raw", "").splitlines() if ln.strip()]
    if not lines:
        flash("Collez au moins une ligne JSON.", "danger")
    else:
        with h.lock:
            n = h.agent.report_missed_attack(lines, g.user, request.form.get("comment", ""))
        flash(f"{n} événement(s) ajouté(s) au buffer." if n else
              "Aucune ligne valide : vérifiez le format JSON des journaux.", "success" if n else "danger")
    return redirect(url_for("web.analysis") + "#adaptation")


@bp.route("/actions/retrain", methods=["POST"])
@analyst_required
def action_retrain():
    h = hub()
    try:
        with h.lock:
            res = h.agent.retrain(g.user)
    except RuntimeError as exc:
        flash(str(exc), "danger")
    else:
        if res["promoted"]:
            flash(f"Modèle v{res['to_version']} promu (remplace v{res['from_version']}). {res['reason']}", "success")
        else:
            flash(f"Modèle v{res['to_version']} rejeté : v{res['kept_version']} reste en service. {res['reason']}", "warning")
    return redirect(url_for("web.analysis") + "#modele")


@bp.route("/actions/evaluate", methods=["POST"])
@analyst_required
def action_evaluate():
    h = hub()
    test_path = Path(h.cfg["paths"]["data_dir"]) / "test_day.jsonl"
    if h.agent.detector is None or not test_path.exists():
        flash("Mesure impossible : modèle non entraîné ou journée de test absente (python -m cybertron demo).", "danger")
    else:
        with h.lock:
            m = evaluate(h.cfg, h.agent.detector, read_jsonl(test_path))
            h.store.add_evaluation("mesure depuis le tableau de bord", m["model_version"], m)
        flash("Mesure ajoutée à l'historique.", "success")
    return redirect(url_for("web.analysis") + "#mesures")


# --------------------------------------------------------------------------- Audit
AUDIT_TYPES = {"": "Tous les types", "detection": "Détections", "detection_update": "Mises à jour d'incident",
               "playbook_update": "Changements de playbook", "human_decision": "Décisions humaines",
               "feedback": "Retours analyste", "retrain": "Réentraînements", "injection": "Injections d'attaque",
               "real_action": "Actions réelles", "real_rollback": "Annulations d'action", "login": "Connexions",
               "account": "Comptes et rôles", "protection": "Mode de protection"}


def _audit_filters() -> tuple[str, str]:
    rtype = request.args.get("type", "")
    return (rtype if rtype in AUDIT_TYPES else ""), request.args.get("inc", "").strip()


@bp.route("/audit")
def audit():
    h = hub()
    rtype, inc = _audit_filters()
    records = h.store.audit_records(rtype or None, inc or None)
    integrity = None
    chain = []
    if request.args.get("verify"):
        integrity = h.store.verify_audit()
        bad = {int(n) for p in integrity["problems"] for n in re.findall(r"ligne (\d+)", p)}
        chain = [{"seq": r["seq"], "hash": r["hash"][:8], "bad": r["seq"] in bad} for r in h.store.audit_records()[-10:]]
    return page("audit.html", "audit", ["Supervision", "Audit"], records=list(reversed(records[-300:])), n_records=len(records),
                rtype=rtype, inc=inc, types=AUDIT_TYPES, kinds=P.KINDS, integrity=integrity, chain=chain,
                qs={"type": rtype, "inc": inc})


# --------------------------------------------------------------------------- État du système
@bp.route("/system")
def system():
    h = hub()
    agent = h.agent
    model = f"{agent.detector.label} v{agent.detector.version}" if agent.detector else "non entraîné"
    reg = read_registry(h.cfg["paths"]["models_dir"])
    if reg and reg[-1].get("status") == "rejeté":
        model += f" (v{reg[-1]['version']} rejetée)"
    conn = read_status(h.cfg)
    sources = []
    if conn:
        for s in conn.get("sources", []):
            sources.append(f"{s['name']} : désactivée" if not s.get("enabled", True) else
                           f"{s['name']} : {'présent' if s.get('exists') else 'fichier absent'}, "
                           f"{s.get('events', 0)} événement(s), {s.get('rejected', 0)} rejetée(s)")
    undoable = [a for a in h.store.real_actions() if a["status"] in ("executed", "dry_run")]
    return page("system.html", "system", ["Système", "État du système"], model=model, llm=h.llm_ok(),
                responder=agent.responder.describe() if agent.responder else None, rejected=agent.parse_stats.rejected,
                conn=conn, conn_when=P.short_ts(conn.get("updated_at")) if conn else "", sources=sources,
                undoable=undoable, protection_on=bool(engine_pids()), blocked=h.store.blocked_ips(), quarantined=h.store.quarantined_accounts(),
                tickets=h.store.tickets()[:20])


@bp.route("/actions/rollback", methods=["POST"])
@analyst_required
def action_rollback():
    h = hub()
    try:
        with h.lock:
            res = h.agent.rollback_action(request.form.get("action_id", ""), g.user)
    except (KeyError, ValueError) as exc:
        flash(str(exc), "danger")
    else:
        flash(res["text"], "success")
    return redirect(url_for("web.system") + "#actions")


# --------------------------------------------------------------------------- Mode transparent
ECOUTER = ["-m", "cybertron", "ecouter", "--suivre", "--depuis-fin"]


def engine_pids() -> list[int]:
    """Processus Python du moteur de détection (cybertron ecouter), sans les shells qui l'ont lancé."""
    try:
        out = subprocess.run(["pgrep", "-f", "cybertron ecouter"], capture_output=True, text=True,
                             timeout=5, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    pids = []
    for p in out.split():
        if not p.isdigit() or int(p) == os.getpid():
            continue
        try:
            comm = Path(f"/proc/{p}/comm").read_text().strip()
        except OSError:
            continue
        if comm.startswith("python"):
            pids.append(int(p))
    return pids


def stop_engine() -> bool:
    """Arrête le moteur (SIGTERM, puis SIGKILL après 3 s). Renvoie True s'il est bien arrêté."""
    for sig, wait in ((signal.SIGTERM, 30), (signal.SIGKILL, 20)):
        for pid in engine_pids():
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
        for _ in range(wait):
            if not engine_pids():
                return True
            time.sleep(0.1)
    return not engine_pids()


def start_engine() -> bool:
    """Relance le moteur en suivant la fin du journal (ce qui s'est passé pendant la pause est ignoré).
    Renvoie True s'il tourne toujours 2 s après le lancement."""
    log = Path.home() / "logs" / "ecouter.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "ab") as fh:
        proc = subprocess.Popen([sys.executable, *ECOUTER], cwd=PROJECT_ROOT, stdout=fh, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True,
                                env={**os.environ, "PYTHONUNBUFFERED": "1"})
    time.sleep(2)
    return proc.poll() is None


ENGINE_LOCK = __import__("threading").Lock()   # deux clics simultanés ne lancent qu'un moteur
PROTECT_UNITS = ("cybertron-moteur", "cybertron-ips")  # moteur de détection + Suricata (IPS inline)


def _systemctl(action: str, unit: str) -> bool:
    """start/stop d'un service via sudo (règle sudoers ciblée pour momo). True si succès."""
    try:
        r = subprocess.run(["sudo", "-n", "systemctl", action, unit],
                           capture_output=True, text=True, timeout=30, check=False)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@bp.route("/actions/clear", methods=["POST"])
@admin_required
def action_clear():
    """Vide le tableau de bord : leve les blocages actifs puis efface les incidents.
    Conserve le journal d'audit, le modele ML et les comptes."""
    h = hub()
    back = url_for("web.control") + "#incidents"
    lifted = failed = 0
    for a in h.store.real_actions(status="executed"):
        try:
            with h.lock:
                res = h.agent.rollback_action(a["action_id"], g.user)
        except (KeyError, ValueError):
            failed += 1
            continue
        if res.get("ok", True):
            lifted += 1
        else:
            failed += 1
    with h.lock:
        n = h.store.clear_incidents()
    detail = f"{n} incident(s) efface(s)"
    if lifted:
        detail += f", {lifted} blocage(s) leve(s)"
    if failed:
        detail += f", {failed} blocage(s) en echec"
    flash(f"Tableau de bord vide : {detail}. Journal d'audit, modele ML et comptes conserves.",
          "success" if not failed else "danger")
    return redirect(back)


@bp.route("/actions/protection", methods=["POST"])
@analyst_required
def action_protection():
    h = hub()
    back = url_for("web.system") + "#protection"
    if request.form.get("etat") == "off":
        with ENGINE_LOCK:
            for _u in PROTECT_UNITS:
                _systemctl("stop", _u)
            time.sleep(1)
            stopped = not engine_pids()
        lifted, failed = 0, 0
        for a in h.store.real_actions():
            if a["status"] != "executed":
                continue
            try:
                with h.lock:                      # verrou pris action par action, comme action_rollback
                    res = h.agent.rollback_action(a["action_id"], g.user)
            except (KeyError, ValueError):
                failed += 1
                continue
            if res.get("ok", True):
                lifted += 1
            else:
                failed += 1
        swept = ""
        try:
            responder = getattr(h.agent, "responder", None)
            if responder is not None:
                r = responder.lift_all_bans()
                if r.get("status") in ("executed", "dry_run", "skipped"):
                    swept = ", pare-feu purgé (bans fantômes levés)"
                else:
                    swept = ", purge pare-feu en échec (voir journaux)"
        except Exception:
            swept = ", purge pare-feu indisponible"
        detail = (f"moteur + Suricata {'arrêtés' if stopped else 'TOUJOURS ACTIFS'}, {lifted} blocage(s) levé(s)"
                  + (f", {failed} annulation(s) en échec" if failed else "") + swept)
        with h.lock:
            h.store.append_audit("protection", operator=g.user, decision="désactivée",
                                 comment=f"mode transparent : {detail}")
        ok = stopped and not failed
        flash(f"Protection désactivée (mode transparent) : {detail}."
              + (" Les attaques passent." if ok else " Vérifiez État du système / Actions exécutées."),
              "success" if ok else "danger")
    else:
        with ENGINE_LOCK:
            for _u in PROTECT_UNITS:
                _systemctl("start", _u)
            time.sleep(2)
            running = bool(engine_pids())
        with h.lock:
            h.store.append_audit("protection", operator=g.user, decision="activée" if running else "échec",
                                 comment="moteur + Suricata relancés" if running
                                 else "le moteur n'a pas démarré (voir journalctl -u cybertron-moteur)")
        if running:
            flash("Protection réactivée : Suricata et le moteur sont actifs, les attaques sont bloquées.", "success")
        else:
            flash("La protection n'a pas démarré : voir journalctl -u cybertron-moteur -u cybertron-ips.", "danger")
    return redirect(back)


# --------------------------------------------------------------------------- Rapports et exports
def report_files(cfg: dict) -> dict[str, Path]:
    """Rapports Markdown du projet : mesures avant / après, adaptation, rapports post-incident déjà écrits."""
    found: dict[str, Path] = {}
    for folder in (Path(cfg["paths"]["reports_dir"]), PROJECT_ROOT / "docs" / "rapports"):
        if folder.is_dir():
            for f in sorted(folder.glob("*.md"), key=lambda f: -f.stat().st_mtime):
                found.setdefault(f.name, f)
    return found


def _title_of(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            return line.lstrip("# ").strip()
    return path.stem


@bp.route("/reports")
def reports():
    h = hub()
    files = [{"name": n, "title": _title_of(p), "when": datetime.fromtimestamp(p.stat().st_mtime).strftime("%d/%m/%Y %H:%M"),
              "kb": max(1, p.stat().st_size // 1024)} for n, p in report_files(h.cfg).items()]
    incs = P.ordered(incidents())
    return page("reports.html", "reports", ["Rapports", "Rapports PDF"], files=files, recent=incs[:12], n_inc=len(incs),
                n_audit=len(h.store.audit_records()), types=AUDIT_TYPES)


def _send(data: bytes | str, mime: str, filename: str) -> Response:
    return Response(data, mimetype=mime, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _pdf_or_md(md: str, title: str, ext: str, filename: str) -> Response:
    if ext == "pdf":
        return _send(markdown_to_pdf(md, title), "application/pdf", f"{filename}.pdf")
    return _send(md, "text/markdown; charset=utf-8", f"{filename}.md")


@bp.route("/export/incident/<incident_id>.<ext>")
def export_incident(incident_id, ext):
    if ext not in ("pdf", "md"):
        abort(404)
    try:
        md = incident_report(hub().store, incident_id)
    except KeyError:
        abort(404)
    return _pdf_or_md(md, f"Rapport post-incident {incident_id}", ext, incident_id)


@bp.route("/export/summary.<ext>")
def export_summary(ext):
    if ext not in ("pdf", "md"):
        abort(404)
    return _pdf_or_md(summary_report(hub().store), "Rapport de synthèse", ext, "synthese_cybertron")


@bp.route("/export/report/<name>.<ext>")
def export_report(name, ext):
    if ext not in ("pdf", "md"):
        abort(404)
    path = report_files(hub().cfg).get(f"{name}.md")      # seuls les fichiers listés sont servis : pas de chemin libre
    if path is None:
        abort(404)
    return _pdf_or_md(path.read_text(encoding="utf-8"), _title_of(path), ext, name)


@bp.route("/export/audit.<ext>")
def export_audit_file(ext):
    if ext not in ("pdf", "json", "csv"):
        abort(404)
    rtype, inc = _audit_filters()
    records = hub().store.audit_records(rtype or None, inc or None)
    if ext == "json":
        return _send(export_audit(records, "json"), "application/json", "audit_cybertron.json")
    if ext == "csv":
        return _send(export_audit(records, "csv"), "text/csv; charset=utf-8", "audit_cybertron.csv")
    rows = [[r["seq"], P.short_ts(r["timestamp"]), P.KINDS.get(r["record_type"], r["record_type"]), r["incident_id"] or "–",
             (r["action_taken"] or r["comment"] or "")[:160], r["human_operator_id"] or "agent", r["hash"][:16] + "…"]
            for r in records[-1000:]]
    scope = AUDIT_TYPES.get(rtype, "Tous les types") + (f", incident {inc}" if inc else "")
    pdf = table_to_pdf("Journal d'audit CyberTron", ["N°", "Horodatage (UTC)", "Type", "Incident", "Contenu", "Auteur", "Hash"],
                       rows, f"{len(records)} entrée(s) ({scope}). Chaîne de hash SHA-256 : la moindre modification casse la chaîne.")
    return _send(pdf, "application/pdf", "audit_cybertron.pdf")


# --------------------------------------------------------------------------- API : état, recherche, autocomplétion
@bp.route("/api/state")
def api_state():
    h = hub()
    incs = incidents()
    return jsonify(incidents=len(incs), pending=sum(1 for i in incs if i["status"] == PENDING),
                   critical=sum(1 for i in incs if i["severity"] == "Critique"), **_stream_info(h.agent))


def _page_entries() -> list[dict]:
    pages = [("web.control", "Contrôle", "Flux suspects, file d'incidents, injection"),
             ("web.investigation", "Enquête", "Dossier d'un incident et validation"),
             ("web.analysis", "Analyse", "Chronologie, mesures, adaptation du modèle"),
             ("web.audit", "Audit", "Journal scellé SHA-256"),
             ("web.reports", "Rapports PDF", "Exporter les rapports"),
             ("web.system", "État du système", "Modèle, connecteur, actions réelles")]
    if g.role == "admin":
        pages.append(("web.admin_users", "Utilisateurs et rôles", "Qui est analyste"))
    return [{"kind": "page", "label": t, "section": "Page", "hint": d, "href": url_for(ep)} for ep, t, d in pages]


@bp.route("/api/search")
def api_search():
    """Résultats de la barre de recherche (pages, incidents, IP et comptes), au fil de la frappe."""
    q = request.args.get("q", "").strip().lower()
    out = [e for e in _page_entries() if not q or q in e["label"].lower() or q in e["hint"].lower()]
    if q:
        n = 0
        for i in P.ordered(incidents()):
            hay = f"{i['incident_id']} {i['entity']} {P.attack_label(i['attack_type'])} {i['severity']}".lower()
            if q in hay:
                out.append({"kind": "incident", "label": f"{P.attack_label(i['attack_type'])} · {i['entity']}",
                            "section": i["severity"], "hint": i["incident_id"],
                            "href": url_for("web.investigation", inc=i["incident_id"]) + "#dossier"})
                n += 1
                if n >= 8:
                    break
        if g.role == "admin":
            out += [{"kind": "user", "label": a["name"], "section": auth.ROLE_LABELS[a["role"]], "hint": "",
                     "href": url_for("web.admin_users", q=a["name"])} for a in auth.list_accounts(hub().cfg) if q in a["name"]][:4]
    return jsonify(results=out[:14])


@bp.route("/api/suggest")
def api_suggest():
    """Autocomplétion des champs de saisie : ``kind`` = incident, entity ou user."""
    kind, q = request.args.get("kind", ""), request.args.get("q", "").strip().lower()
    items: list[dict] = []
    if kind == "incident":
        items = [{"value": i["incident_id"], "label": f"{P.attack_label(i['attack_type'])} · {i['entity']} · {i['severity']}"}
                 for i in P.ordered(incidents()) if q in f"{i['incident_id']} {i['entity']} {P.attack_label(i['attack_type'])}".lower()]
    elif kind == "entity":
        seen: dict[str, str] = {}
        for i in incidents():
            seen.setdefault(i["entity"], P.attack_label(i["attack_type"]))
        items = [{"value": e, "label": t} for e, t in seen.items() if q in e.lower() or q in t.lower()]
    elif kind == "user" and g.role == "admin":
        items = [{"value": a["name"], "label": auth.ROLE_LABELS[a["role"]]} for a in auth.list_accounts(hub().cfg) if q in a["name"]]
    return jsonify(items=items[:8])


# --------------------------------------------------------------------------- Administration des comptes
@bp.route("/admin/users")
@admin_required
def admin_users():
    accounts = auth.list_accounts(hub().cfg)
    counts = {r: sum(1 for a in accounts if a["role"] == r) for r in auth.ROLES}
    return page("admin_users.html", "admin", ["Administration", "Utilisateurs et rôles"], accounts=accounts, counts=counts,
                roles=auth.ROLES, labels=auth.ROLE_LABELS, q=request.args.get("q", ""))


@bp.route("/admin/users/<name>/role", methods=["POST"])
@admin_required
def admin_set_role(name):
    try:
        auth.set_role(hub().cfg, name, request.form.get("role", ""), g.user, hub().store)
    except ValueError as exc:
        flash(str(exc), "danger")
    else:
        flash(f"Rôle de {name} : {auth.ROLE_LABELS[request.form['role']]}.", "success")
    return redirect(url_for("web.admin_users"))


@bp.route("/admin/users/<name>/delete", methods=["POST"])
@admin_required
def admin_delete(name):
    if name == g.user:
        flash("Vous ne pouvez pas supprimer votre propre compte.", "danger")
    else:
        try:
            auth.delete_account(hub().cfg, name, g.user, hub().store)
        except ValueError as exc:
            flash(str(exc), "danger")
        else:
            flash(f"Compte {name} supprimé.", "success")
    return redirect(url_for("web.admin_users"))


@bp.route("/admin/users/create", methods=["POST"])
@admin_required
def admin_create():
    h = hub()
    role = request.form.get("role", "user")
    try:
        auth.validate_role(role)
        name = auth.add_analyst(h.cfg, request.form.get("username", ""), request.form.get("password", ""), role=role)
        h.store.append_audit("account", None, operator=g.user, decision="created", comment=f"compte {name} créé, rôle {role}")
    except ValueError as exc:
        flash(str(exc), "danger")
    else:
        flash(f"Compte {name} créé ({auth.ROLE_LABELS[role]}).", "success")
    return redirect(url_for("web.admin_users"))


# --------------------------------------------------------------------------- Retours (feedback)
@bp.route("/feedback")
def feedback():
    """Messagerie de retours : les utilisateurs signalent ce qui peut etre ameliore."""
    from ..feedback import list_feedback, smtp_ready, CATEGORIES
    h = hub()
    dest = (h.cfg.get("feedback") or {}).get("to") or "momoalexandre10@gmail.com"
    return page("feedback.html", "feedback", ["Supervision", "Feedback"],
                entries=list_feedback(h.cfg, 50), categories=CATEGORIES,
                smtp_ready=smtp_ready(h.cfg), dest=dest)


@bp.route("/actions/feedback", methods=["POST"])
def submit_feedback():
    """Enregistre le retour en local et tente de l'envoyer par e-mail a l'equipe."""
    from ..feedback import save_feedback, send_feedback_email, CATEGORIES
    h = hub()
    category = (request.form.get("category") or "autre").strip()
    if category not in CATEGORIES:
        category = "autre"
    message = (request.form.get("message") or "").strip()
    subject = (request.form.get("subject") or "").strip()
    email = (request.form.get("email") or "").strip()
    anonymous = bool(request.form.get("anonymous"))
    back = safe_next(request.form.get("back"), url_for("web.feedback"))
    if anonymous:
        email = ""
    elif "@" not in email or "." not in email.split("@")[-1]:
        flash("Indiquez une adresse e-mail valide, ou choisissez l'envoi anonyme.", "warning")
        return redirect(back)
    if len(message) < 5:
        flash("Votre retour est trop court : decrivez ce qui peut etre ameliore.", "warning")
        return redirect(back)
    entry = save_feedback(h.cfg, category=category, message=message, author=g.user, subject=subject, client_email=email, anonymous=anonymous)
    ok, detail = send_feedback_email(h.cfg, entry)
    if ok:
        flash("Merci ! Votre retour a ete enregistre et envoye a " + detail + ".", "success")
    else:
        flash("Merci ! Votre retour a ete enregistre. L'envoi par e-mail n'a pas pu se faire (" + detail + ").", "info")
    return redirect(back)


@bp.route("/actions/feedback/clear", methods=["POST"])
@admin_required
def clear_feedback_action():
    """Efface tous les retours recus (reserve a l'administrateur)."""
    from ..feedback import clear_feedback
    h = hub()
    n = clear_feedback(h.cfg)
    flash((str(n) + " retour(s) efface(s).") if n else "Aucun retour a effacer.", "success" if n else "info")
    return redirect(url_for("web.feedback"))
