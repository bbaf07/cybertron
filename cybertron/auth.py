"""Comptes et rôles : qui a le droit de signer une décision de quarantaine.

Avant, l'identifiant de l'analyste était un simple champ texte : n'importe qui pouvait signer une
décision au nom d'un autre. Désormais, chaque compte est protégé par un mot de passe et porte un rôle :

* ``user`` : consulte le tableau de bord, ne décide rien (rôle donné à toute inscription) ;
* ``analyst`` : signe les décisions, qualifie les alertes, injecte des attaques, réentraîne le modèle ;
* ``admin`` : fait tout ce que fait un analyste, et décide qui est analyste (page Administration).

Le tout premier compte créé devient administrateur ; ensuite, seul un administrateur change les rôles.
Les comptes créés avant l'introduction des rôles (sans champ ``role``) restent des analystes.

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

ROLES = ("user", "analyst", "admin")
ROLE_LABELS = {"user": "Utilisateur", "analyst": "Analyste", "admin": "Administrateur"}
DEFAULT_ROLE = "user"
LEGACY_ROLE = "analyst"          # comptes créés avant les rôles


_failures: dict[str, list[float]] = {}
_lock = threading.Lock()
_file_lock = threading.RLock()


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


def _save(cfg: dict, accounts: dict) -> None:
    path = analysts_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(accounts, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _role(account: dict | None) -> str | None:
    if account is None:
        return None
    return account.get("role") or LEGACY_ROLE


def can_analyze(role: str | None) -> bool:
    """Vrai pour qui peut signer une décision : analyste ou administrateur."""
    return role in ("analyst", "admin")


def role_of(cfg: dict, name: str) -> str | None:
    """Rôle d'un compte (``None`` s'il n'existe pas)."""
    return _role(_load(cfg).get((name or "").strip().lower()))


def has_accounts(cfg: dict) -> bool:
    return bool(_load(cfg))


def list_accounts(cfg: dict) -> list[dict]:
    """Tous les comptes, sans empreinte de mot de passe : identifiant, rôle, date de création."""
    return [{"name": n, "role": _role(a), "created_at": a.get("created_at", "")}
            for n, a in sorted(_load(cfg).items())]


def list_analysts(cfg: dict) -> list[str]:
    """Identifiants des comptes qui peuvent signer une décision (analystes et administrateurs)."""
    return sorted(n for n, a in _load(cfg).items() if can_analyze(_role(a)))


def validate_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not NAME_RE.match(name):
        raise ValueError("Identifiant invalide : 3 à 32 caractères parmi a-z, 0-9, point, tiret et souligné.")
    return name


def validate_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Mot de passe trop court : {MIN_PASSWORD_LENGTH} caractères au moins.")


def validate_role(role: str) -> str:
    if role not in ROLES:
        raise ValueError(f"Rôle inconnu : {role!r} (attendu : {', '.join(ROLES)}).")
    return role


def add_analyst(cfg: dict, name: str, password: str, replace: bool = False, role: str = "analyst") -> str:
    """Crée un compte (rôle analyste par défaut : c'est la commande ``add-analyst``)."""
    name = validate_name(name)
    validate_password(password)
    validate_role(role)
    with _file_lock:
        accounts = _load(cfg)
        if name in accounts and not replace:
            raise ValueError(f"Le compte {name} existe déjà.")
        accounts[name] = {"password": hash_password(password), "role": role, "created_at": utc_now()}
        _save(cfg, accounts)
    return name


def register(cfg: dict, name: str, password: str, store=None) -> tuple[str, str]:
    """Inscription en libre-service : un identifiant et un mot de passe, rien d'autre.

    Le premier compte du système devient administrateur (sinon personne ne pourrait attribuer de
    rôles) ; les suivants sont de simples utilisateurs, qu'un administrateur promeut analystes.
    Renvoie ``(identifiant, rôle)``.
    """
    with _file_lock:
        role = DEFAULT_ROLE if _load(cfg) else "admin"
        name = add_analyst(cfg, name, password, role=role)
    _audit(store, name, "signup", f"compte créé en libre-service, rôle {role}", "account")
    return name, role


def _admins(accounts: dict) -> list[str]:
    return [n for n, a in accounts.items() if _role(a) == "admin"]


def set_role(cfg: dict, name: str, role: str, by: str, store=None) -> None:
    """Un administrateur change le rôle d'un compte. Le dernier administrateur ne peut pas être rétrogradé."""
    name = (name or "").strip().lower()
    validate_role(role)
    with _file_lock:
        accounts = _load(cfg)
        if name not in accounts:
            raise ValueError(f"Aucun compte {name}.")
        before = _role(accounts[name])
        if before == "admin" and role != "admin" and _admins(accounts) == [name]:
            raise ValueError("Impossible : c'est le dernier administrateur.")
        accounts[name]["role"] = role
        _save(cfg, accounts)
    if before != role:
        _audit(store, by, "role_change", f"rôle de {name} : {before} → {role}", "account")


def delete_account(cfg: dict, name: str, by: str, store=None) -> None:
    name = (name or "").strip().lower()
    with _file_lock:
        accounts = _load(cfg)
        if name not in accounts:
            raise ValueError(f"Aucun compte {name}.")
        if _role(accounts[name]) == "admin" and _admins(accounts) == [name]:
            raise ValueError("Impossible : c'est le dernier administrateur.")
        accounts.pop(name)
        _save(cfg, accounts)
    _audit(store, by, "account_deleted", f"compte {name} supprimé", "account")


def remove_analyst(cfg: dict, name: str) -> bool:
    with _file_lock:
        accounts = _load(cfg)
        if accounts.pop((name or "").strip().lower(), None) is None:
            return False
        _save(cfg, accounts)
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


def _audit(store, key: str, decision: str, comment: str, record_type: str = "login") -> None:
    """Scelle une tentative de connexion ou un changement de compte dans le journal d'audit (chaîne SHA-256)."""
    if store is not None:
        store.append_audit(record_type, None, operator=key[:64] or "(vide)", decision=decision, comment=comment)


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
