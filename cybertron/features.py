"""Calcul des variables sur fenêtres glissantes (doc. technique §4.2).

| Variable               | Source    | Fenêtre               | Utilisée par        |
|------------------------|-----------|-----------------------|---------------------|
| failed_logins_60s      | auth      | 60 s, par IP source   | R-BF-01, ML         |
| distinct_users_5min    | auth      | 5 min, par IP source  | ML                  |
| success_after_fail     | auth      | 5 min, par IP source  | R-BF-02             |
| priv_cmds_per_hour     | privilege | 1 h, par utilisateur  | ML                  |
| off_hours_privilege    | privilege | événement             | ML, R-PA-01         |
| denied_ratio           | privilege | 1 h, par utilisateur  | ML                  |
| denied_cmds_per_hour   | privilege | 1 h, par utilisateur  | R-PA-03             |
| bytes_out_per_min      | network   | 1 min, par IP source  | ML, R-TR-01         |
| requests_per_min       | network   | 1 min, par IP source  | ML                  |
| distinct_dst_ports_60s | network   | 60 s, par IP source   | ML, R-TR-02         |

Deux variables complètent le tableau : ``required_level`` (niveau de privilège demandé, 1 à 3) et
``dst_is_external`` (destination hors du réseau interne). Le temps utilisé est celui des événements.
"""

from __future__ import annotations

import ipaddress
import math
from collections import defaultdict, deque

from .parser import LEVELS, LogEvent

# Variables passées au modèle ML, par source
ML_FEATURES: dict[str, list[str]] = {
    "auth": ["failed_logins_60s", "distinct_users_5min"],
    "privilege": ["priv_cmds_per_hour", "off_hours_privilege", "denied_ratio", "required_level"],
    "network": ["log_bytes_out_per_min", "requests_per_min", "distinct_dst_ports_60s", "dst_is_external"],
}

# Libellés lisibles pour le tableau de bord et les explications
FEATURE_LABELS = {
    "failed_logins_60s": "échecs de connexion en 60 s",
    "distinct_users_5min": "comptes différents visés en 5 min",
    "failures_5min": "échecs de connexion en 5 min",
    "success_after_fail": "succès après une série d'échecs",
    "priv_cmds_per_hour": "commandes à privilèges en 1 h",
    "off_hours_privilege": "commande hors heures ouvrées",
    "denied_ratio": "part de commandes refusées en 1 h",
    "denied_cmds_per_hour": "commandes refusées en 1 h",
    "command": "commande exécutée",
    "authorized_off_hours": "compte autorisé hors heures",
    "required_level": "niveau de privilège demandé",
    "bytes_out_per_min": "octets envoyés en 1 min",
    "log_bytes_out_per_min": "octets envoyés en 1 min (log10)",
    "requests_per_min": "requêtes en 1 min",
    "distinct_dst_ports_60s": "ports de destination différents en 60 s",
    "dst_is_external": "destination externe",
}


def _prune(window: deque, now: float, span: float) -> None:
    while window and window[0][0] <= now - span:
        window.popleft()


# Réseau interne du laboratoire (RFC 1918). On n'utilise pas ``ip.is_private`` : Python y range
# aussi les plages de documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), qui jouent
# ici le rôle d'Internet.
INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                      "127.0.0.0/8")]


def _is_external(ip: str, internal=None) -> int:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return 1
    nets = internal if internal is not None else INTERNAL_NETWORKS
    return 0 if any(addr.version == net.version and addr in net for net in nets) else 1


def engine_from_config(cfg: dict) -> "FeatureEngine":
    bh = (cfg or {}).get("business_hours", {})
    internal = ((cfg or {}).get("lab") or {}).get("internal_networks")
    nets = [ipaddress.ip_network(n, strict=False) for n in internal] if internal else None
    return FeatureEngine(bh.get("start", 7), bh.get("end", 19), nets)


class FeatureEngine:
    """Maintient l'état des fenêtres glissantes et calcule les variables de chaque événement.

    ``internal_networks`` : réseau « interne » du laboratoire (défaut : RFC 1918). Dans un labo réel
    entièrement privé, on y met le seul sous-réseau des machines protégées, pour que la machine de
    l'attaquant compte comme une destination externe (exfiltration, R-TR-01)."""

    def __init__(self, business_start: int = 7, business_end: int = 19, internal_networks=None):
        self.business_start = business_start
        self.business_end = business_end
        self.internal_networks = internal_networks
        self._auth_fail = defaultdict(deque)      # ip -> (t,)
        self._auth_users = defaultdict(deque)     # ip -> (t, user)
        self._priv_cmds = defaultdict(deque)      # user -> (t, denied)
        self._net = defaultdict(deque)            # ip -> (t, bytes_out, requests, port)
        self.known_users: set[str] = set()

    def compute(self, event: LogEvent) -> dict:
        now = event.ts.timestamp()
        f = event.fields
        if event.type == "auth":
            return self._auth(now, f)
        if event.type == "privilege":
            return self._privilege(now, event, f)
        return self._network(now, f)

    # ------------------------------------------------------------------ auth
    def _auth(self, now: float, f: dict) -> dict:
        ip, user = f["src_ip"], f["user"]
        self.known_users.add(user)
        fails, users = self._auth_fail[ip], self._auth_users[ip]
        _prune(fails, now, 300)
        _prune(users, now, 300)
        failures_before = len(fails)  # échecs des 5 dernières minutes, avant cet événement
        if f["status"] == "failure":
            fails.append((now,))
        users.append((now, user))
        failed_60 = sum(1 for (t,) in fails if t > now - 60)
        return {
            "entity_type": "ip", "entity": ip, "user": user, "status": f["status"],
            "failed_logins_60s": failed_60,
            "failures_5min": len(fails),
            "distinct_users_5min": len({u for _, u in users}),
            "success_after_fail": int(f["status"] == "success" and failures_before > 0),
            "failures_before_success": failures_before if f["status"] == "success" else 0,
        }

    # ------------------------------------------------------------- privilege
    def _privilege(self, now: float, event: LogEvent, f: dict) -> dict:
        user = f["user"]
        self.known_users.add(user)
        window = self._priv_cmds[user]
        _prune(window, now, 3600)
        window.append((now, int(not f["granted"])))
        n = len(window)
        denied = sum(d for _, d in window)
        hour, weekday = event.ts.hour, event.ts.weekday()
        off_hours = int(weekday >= 5 or hour < self.business_start or hour >= self.business_end)
        return {
            "entity_type": "user", "entity": user, "command": f["command"], "granted": f["granted"],
            "priv_cmds_per_hour": n,
            "denied_ratio": round(denied / n, 3),
            "denied_cmds_per_hour": denied,
            "off_hours_privilege": off_hours,
            "required_level": LEVELS[f["required_level"]],
        }

    # --------------------------------------------------------------- network
    def _network(self, now: float, f: dict) -> dict:
        ip = f["src_ip"]
        window = self._net[ip]
        _prune(window, now, 60)
        window.append((now, f["bytes_out"], f["requests"], f["dst_port"]))
        bytes_min = sum(b for _, b, _, _ in window)
        return {
            "entity_type": "ip", "entity": ip, "dst_ip": f["dst_ip"], "dst_port": f["dst_port"],
            "bytes_out_per_min": bytes_min,
            "log_bytes_out_per_min": round(math.log10(1 + bytes_min), 4),
            "requests_per_min": sum(q for _, _, q, _ in window),
            "distinct_dst_ports_60s": len({p for _, _, _, p in window}),
            "dst_is_external": _is_external(f["dst_ip"], self.internal_networks),
        }


def vector(source: str, features: dict) -> list[float]:
    """Vecteur numérique ordonné attendu par le modèle ML de la source."""
    return [float(features[name]) for name in ML_FEATURES[source]]
