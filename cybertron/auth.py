"""Comptes analystes : qui a le droit de signer une décision de quarantaine.

Avant, l'identifiant de l'analyste était un simple champ texte : n'importe qui pouvait signer une
décision au nom d'un autre. Désormais, chaque analyste a un compte protégé par un mot de passe.

* Les mots de passe ne sont jamais stockés : seulement une empreinte PBKDF2-SHA256 salée
  (600 000 itérations, sel aléatoire de 16 octets), comparée en temps constant.
* Après 5 échecs pour un même compte, la connexion est bloquée 5 minutes.
* Les comptes sont dans ``data/analysts.json`` (hors dépôt Git) et se gèrent en ligne de commande :
  ``python -m cybertron add-analyst <nom>``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
from pathlib import Path

from .store import utc_now

ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 10
MAX_FAILURES = 5
LOCK_SECONDS = 300
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")

_failures: dict[str, list[float]] = {}
_lock = threading.Lock()


def analysts_path(cfg: dict) -> Path:
    paths = cfg.get("paths", {})
    return Path(paths.get("analysts", Path(paths.get("data_dir", "data")) / "analysts.json"))


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(iterations, base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(computed, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def _load(cfg: dict) -> dict:
    path = analysts_path(cfg)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def list_analysts(cfg: dict) -> list[str]:
    return sorted(_load(cfg))


def validate_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not NAME_RE.match(name):
        raise ValueError("Identifiant invalide : 3 à 32 caractères parmi a-z, 0-9, point, tiret et souligné.")
    return name


def validate_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Mot de passe trop court : {MIN_PASSWORD_LENGTH} caractères au moins.")


def add_analyst(cfg: dict, name: str, password: str, replace: bool = False) -> str:
    name = validate_name(name)
    validate_password(password)
    accounts = _load(cfg)
    if name in accounts and not replace:
        raise ValueError(f"Le compte {name} existe déjà.")
    accounts[name] = {"password": hash_password(password), "created_at": utc_now()}
    path = analysts_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(accounts, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return name


def remove_analyst(cfg: dict, name: str) -> bool:
    accounts = _load(cfg)
    if accounts.pop((name or "").strip().lower(), None) is None:
        return False
    analysts_path(cfg).write_text(json.dumps(accounts, indent=2), encoding="utf-8")
    return True


_DECOY: list[str] = []


def _decoy() -> str:
    """Empreinte factice, calculée une fois, au même coût qu'une vraie."""
    if not _DECOY:
        _DECOY.append(hash_password(os.urandom(12).hex()))
    return _DECOY[0]


def seconds_locked(name: str) -> int:
    """Secondes restantes de blocage pour ce compte (0 si la connexion est permise)."""
    with _lock:
        recent = [t for t in _failures.get(name, []) if time.monotonic() - t < LOCK_SECONDS]
        _failures[name] = recent
        if len(recent) < MAX_FAILURES:
            return 0
        return int(LOCK_SECONDS - (time.monotonic() - recent[-MAX_FAILURES])) + 1


def _audit(store, key: str, decision: str, comment: str) -> None:
    """Scelle la tentative de connexion dans le journal d'audit (chaîne SHA-256), si un journal est fourni."""
    if store is not None:
        store.append_audit("login", None, operator=key[:64] or "(vide)", decision=decision, comment=comment)


def authenticate(cfg: dict, name: str, password: str, store=None) -> str | None:
    """Renvoie l'identifiant normalisé si le mot de passe est bon, sinon ``None``.

    Lève ``PermissionError`` pendant un blocage après trop d'échecs. Chaque tentative (réussie, refusée
    ou bloquée) est scellée dans le journal d'audit quand ``store`` est fourni ; le mot de passe, lui,
    n'y figure jamais.
    """
    key = (name or "").strip().lower()
    wait = seconds_locked(key)
    if wait:
        _audit(store, key, "locked", f"connexion refusée : compte bloqué encore {wait} s")
        raise PermissionError(f"Trop d'échecs pour ce compte : réessayez dans {wait} s.")
    account = _load(cfg).get(key)
    # Même coût de calcul que le compte existe ou non : on ne révèle pas quels comptes existent
    ok = verify_password(password or "", account["password"] if account else _decoy())
    if ok and account:
        with _lock:
            _failures.pop(key, None)
        _audit(store, key, "success", "connexion réussie")
        return key
    with _lock:
        _failures.setdefault(key, []).append(time.monotonic())
        failures = len(_failures[key])
    _audit(store, key, "failure", f"identifiant ou mot de passe incorrect (échec {failures}/{MAX_FAILURES})")
    return None


def record_logout(store, name: str) -> None:
    _audit(store, (name or "").strip().lower(), "logout", "déconnexion")
