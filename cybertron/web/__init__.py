"""Interface web de CyberTron (Flask), habillée avec le template Adminator.

Remplace l'ancien tableau de bord Streamlit. Les quatre vues (Contrôle, Enquête, Analyse, Audit) gardent leur
rôle, auxquelles s'ajoutent les rapports exportables en PDF, l'état du système et l'administration des
comptes. Lancement : ``python -m cybertron web`` (ou ``gunicorn "cybertron.web:create_app()"``).
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from pathlib import Path

import requests
from flask import Flask, abort, g, request, session

from ..agent import CyberTronAgent
from ..config import load_config
from . import present


class Hub:
    """État partagé par toutes les requêtes : l'agent (un seul par processus) et son verrou."""

    def __init__(self, cfg: dict | None = None, agent: CyberTronAgent | None = None):
        self.agent = agent or CyberTronAgent(cfg or load_config())
        self.cfg = self.agent.cfg
        self.store = self.agent.store
        # Le flux simulé de la journée (data/live_stream.jsonl) se rejoue à la demande, comme avant
        path = Path(self.cfg["paths"]["data_dir"]) / "live_stream.jsonl"
        if not hasattr(self.agent, "stream_lines"):
            self.agent.stream_lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
            self.agent.stream_pos = 0
        self.lock = threading.RLock()          # une seule opération qui modifie l'agent à la fois
        self._llm: tuple[float, bool] = (0.0, False)

    def llm_ok(self) -> bool:
        stamp, ok = self._llm
        if time.monotonic() - stamp > 20:
            try:
                ok = requests.get(f"{self.cfg['llm']['url']}/api/tags", timeout=1).ok
            except requests.RequestException:
                ok = False
            self._llm = (time.monotonic(), ok)
        return ok


def _secret_key(cfg: dict) -> str:
    """Clé de signature des sessions : variable d'environnement, sinon fichier persistant (droits 600)."""
    if os.environ.get("CYBERTRON_SECRET"):
        return os.environ["CYBERTRON_SECRET"]
    path = Path(cfg["paths"]["data_dir"]) / "secret_key"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    path.write_text(key, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


from . import i18n  # noqa: E402


def create_app(cfg: dict | None = None, agent: CyberTronAgent | None = None) -> Flask:
    from .routes import bp

    app = Flask(__name__, static_folder="static", template_folder="templates")
    hub = Hub(cfg, agent)
    app.config.update(HUB=hub, SECRET_KEY=_secret_key(hub.cfg), SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=12 * 3600,
                      MAX_CONTENT_LENGTH=2 * 1024 * 1024, JSON_AS_ASCII=False)
    app.register_blueprint(bp)

    @app.before_request
    def _csrf():
        """Toute requête qui modifie quelque chose doit porter le jeton de la session."""
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
            if not secrets.compare_digest(sent, session["csrf"]):
                abort(400, "Jeton de sécurité invalide ou expiré : rechargez la page.")

    @app.after_request
    def _headers(resp):
        # Version anglaise : la page (ou le JSON) française est traduite à la sortie.
        if (request.cookies.get(i18n.COOKIE) == "en" and request.endpoint != "static"
                and not resp.direct_passthrough and not resp.is_streamed):
            if resp.mimetype == "text/html":
                resp.set_data(i18n.translate_html(resp.get_data(as_text=True)))
            elif resp.mimetype == "application/json":
                try:
                    data = json.loads(resp.get_data(as_text=True))
                    resp.set_data(json.dumps(i18n.translate_json(data), ensure_ascii=False))
                except ValueError:
                    pass
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                "font-src 'self'; "
                                "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        if request.endpoint != "static":
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.context_processor
    def _globals():
        from .routes import nav_for, notifications_for
        from .. import auth
        user = getattr(g, "user", None)
        role = getattr(g, "role", None)
        extra = {}
        if user:
            extra = {"nav": nav_for(role, request.endpoint), **notifications_for(hub)}
        lang = "en" if request.cookies.get(i18n.COOKIE) == "en" else "fr"
        return {"lang": lang, "tr_js": i18n.js_strings(i18n.JS_KEYS) if lang == "en" else {},
                "user": user, "role": role, "role_label": auth.ROLE_LABELS.get(role, ""),
                "is_analyst": auth.can_analyze(role), "is_admin": role == "admin",
                "csrf_token": session.get("csrf", ""), "p": present, "today": present.today_fr(), "agent": hub.agent,
                "initials": (user or "?")[:2].upper(), **extra}

    return app
