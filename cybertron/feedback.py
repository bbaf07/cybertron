"""Retours clients (feedback) : enregistrement local + envoi e-mail facultatif (SMTP).

Le client peut envoyer son retour de deux facons : en renseignant son e-mail (il sera alors
identifiable, e-mail en Reply-To), ou de facon anonyme (aucune adresse n'est transmise).

Les identifiants SMTP viennent soit des variables d'environnement CYBERTRON_SMTP_* / CYBERTRON_FEEDBACK_TO,
soit du bloc ``feedback`` de config/settings.yaml. Le mot de passe (mot de passe d'application Gmail) reste
sur la machine et n'est jamais versionne. Si rien n'est configure, le retour est seulement enregistre en local.
"""
from __future__ import annotations

import json
import os
import smtplib
import ssl
import uuid
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path

CATEGORIES = {
    "administrateur": "Administrateur",
    "auditeur": "Auditeur",
    "autre": "Autre",
}

# Etiquette par defaut : marque tout retour comme un feedback produit CyberTron.
TAG = "[CyberTron • Feedback produit]"


def _path(cfg) -> Path:
    return Path(cfg["paths"]["data_dir"]) / "feedback.jsonl"


def save_feedback(cfg, *, category, message, author, subject="", client_email="", anonymous=False):
    """Ajoute un retour au journal local (data/feedback.jsonl) et renvoie l'entree creee."""
    anonymous = bool(anonymous)
    if anonymous:
        client_email = ""
    entry = {
        "id": uuid.uuid4().hex[:10],
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "category": category,
        "category_label": CATEGORIES.get(category, "Autre"),
        "subject": (subject or "").strip(),
        "message": (message or "").strip(),
        "author": author or "anonyme",
        "client_email": (client_email or "").strip(),
        "anonymous": anonymous,
    }
    p = _path(cfg)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def list_feedback(cfg, limit=50):
    """Les derniers retours, le plus recent en premier."""
    p = _path(cfg)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    out.reverse()
    return out[:limit]


def clear_feedback(cfg) -> int:
    """Efface tous les retours (data/feedback.jsonl). Renvoie le nombre supprime."""
    p = _path(cfg)
    if not p.exists():
        return 0
    n = sum(1 for line in p.read_text(encoding="utf-8").splitlines() if line.strip())
    p.unlink()
    return n


def smtp_settings(cfg) -> dict:
    """Fusionne les variables d'environnement (prioritaires) et le bloc feedback de la config."""
    fb = cfg.get("feedback") or {}

    def pick(key, default=""):
        return os.environ.get("CYBERTRON_SMTP_" + key.upper()) or fb.get(key) or default

    user = pick("user")
    to = os.environ.get("CYBERTRON_FEEDBACK_TO") or fb.get("to") or "momoalexandre10@gmail.com"
    return {
        "host": pick("host", "smtp.gmail.com"),
        "port": int(pick("port", "587") or 587),
        "user": user,
        "password": os.environ.get("CYBERTRON_SMTP_PASSWORD") or fb.get("password") or "",
        "to": to,
        "from": pick("from", user or to),
    }


def smtp_ready(cfg) -> bool:
    s = smtp_settings(cfg)
    return bool(s["user"] and s["password"])


def build_message(entry, s) -> EmailMessage:
    """Construit le courriel etiquete CyberTron. Si le retour est anonyme, aucune identite n'est transmise."""
    anon = bool(entry.get("anonymous")) or not entry.get("client_email")
    client = "(anonyme)" if anon else entry["client_email"]
    author = "(anonyme)" if anon else str(entry.get("author") or "anonyme")
    obj = (" — " + entry["subject"]) if entry.get("subject") else ""
    msg = EmailMessage()
    msg["Subject"] = TAG + " " + entry["category_label"] + " de " + client + obj
    msg["From"] = s["from"]
    msg["To"] = s["to"]
    if not anon and entry.get("client_email"):
        msg["Reply-To"] = entry["client_email"]        # repondre va directement au client
    msg["X-CyberTron-Feedback"] = "1"                   # etiquette technique : c'est un retour produit
    body = (
        "================= RETOUR PRODUIT CYBERTRON =================\n"
        "Ceci est un feedback envoye via l'application CyberTron.\n"
        "(Ce n'est PAS un courriel personnel.)\n"
        "-----------------------------------------------------------\n"
        "Client (e-mail d'expedition) : " + client + "\n"
        "Categorie : " + entry["category_label"] + "\n"
        "Compte CyberTron : " + author + "\n"
        "Date : " + entry["created_at"] + "\n"
        "Objet : " + (entry.get("subject") or "(sans objet)") + "\n"
        "-----------------------------------------------------------\n"
        "Message :\n" + entry["message"] + "\n"
        "===========================================================\n"
        + ("Retour anonyme : aucune adresse de reponse n'a ete fournie.\n" if anon
           else "Pour repondre au client, utilisez Repondre (Reply-To = son e-mail).\n")
    )
    msg.set_content(body)
    return msg


def send_feedback_email(cfg, entry) -> "tuple[bool, str]":
    """Envoie le retour par e-mail. Renvoie (True, destinataire) ou (False, raison)."""
    s = smtp_settings(cfg)
    if not (s["user"] and s["password"]):
        return False, "SMTP non configure (identifiant ou mot de passe manquant)"
    msg = build_message(entry, s)
    try:
        with smtplib.SMTP(s["host"], s["port"], timeout=15) as srv:
            srv.ehlo()
            srv.starttls(context=ssl.create_default_context())
            srv.login(s["user"], s["password"])
            srv.send_message(msg)
        return True, s["to"]
    except Exception as exc:  # noqa: BLE001 - on remonte la raison telle quelle a l'ecran
        return False, type(exc).__name__ + ": " + str(exc)
