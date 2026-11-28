"""Injection d'attaques à la demande, pour les tests et la démonstration (laboratoire uniquement).

Les scénarios sont décrits dans ``config/scenarios.yaml`` (générateur + paramètres) : on en ajoute sans
toucher au code. Un fichier JSONL d'événements personnalisés peut aussi être injecté. Dans les deux cas,
les événements passent par le même chemin que le flux simulé (parseur, variables, signatures, ML,
playbook, explication, audit), et l'injection elle-même est scellée dans le journal d'audit.

Garde-fou : les adresses publiques doivent appartenir aux plages de documentation (RFC 5737) et les
adresses privées au laboratoire (10.0.0.0/8). Toute autre adresse est refusée.
"""

from __future__ import annotations

import ipaddress
import json
import random
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from .simulator import EMPLOYEES, SERVERS, _iso

DEFAULT_FILE = Path(__file__).resolve().parent.parent / "config" / "scenarios.yaml"
DOC_NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
LAB_NETWORK = ipaddress.ip_network("10.0.0.0/8")
ATTACKER_NET, EXTERNAL_NET = "198.51.100", "203.0.113"
ATTACK_TYPES = {"brute_force", "privilege_abuse", "abnormal_traffic"}
GENERATORS = {
    "auth_failures": {"count": 10, "interval": [1, 4], "rotate_users": False, "success_at_end": False},
    "privilege_commands": {"count": 5, "interval": [20, 90], "commands": ["sudo cat /etc/shadow"],
                           "granted_ratio": 0.5, "level": "root", "hour": None},
    "network_flows": {"count": 10, "interval": [10, 20], "destination": "external", "ports": [443],
                      "bytes": [1000, 10000], "requests": [1, 5]},
}
LEVELS = {"user", "admin", "root"}
MAX_EVENTS = 5000


class ScenarioError(ValueError):
    """Scénario, paramètre ou adresse refusés : le message dit pourquoi."""


def lab_ip(value: str, what: str = "adresse", networks=None) -> str:
    """Refuse toute adresse hors laboratoire (documentation RFC 5737, réseau interne 10.0.0.0/8 ou, si
    fournis, les réseaux du labo configurés dans ``lab.networks``, ex. 192.168.20.0/24 pour DVWA)."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ScenarioError(f"{what} invalide : {value}") from exc
    extra = list(networks or [])
    if extra and not any(ip.version == n.version and ip in n for n in DOC_NETWORKS + extra + [LAB_NETWORK]):
        raise ScenarioError(f"{what} {ip} refusée : hors du réseau du laboratoire (lab.networks : "
                            f"{', '.join(str(n) for n in extra)}).")
    if not (ip in LAB_NETWORK or any(ip.version == n.version and ip in n for n in DOC_NETWORKS + extra)):
        raise ScenarioError(f"{what} {ip} refusée : laboratoire uniquement (192.0.2.0/24, 198.51.100.0/24, "
                            "203.0.113.0/24 ou réseau interne 10.0.0.0/8).")
    return str(ip)


def check_user(value: str) -> str:
    value = str(value).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", value):
        raise ScenarioError(f"Compte invalide : « {value} » (lettres, chiffres, _ . -, 32 caractères au plus).")
    return value


def _pair(value, where: str) -> list[float]:
    if isinstance(value, (int, float)):
        value = [value, value]
    if not (isinstance(value, list) and len(value) == 2 and all(isinstance(v, (int, float)) for v in value)
            and 0 <= value[0] <= value[1]):
        raise ScenarioError(f"{where} : attendu [min, max] avec 0 ≤ min ≤ max.")
    return [float(value[0]), float(value[1])]


class ScenarioBook:
    def __init__(self, data: dict, source: str = "scenarios.yaml"):
        if not isinstance(data, dict) or not isinstance(data.get("scenarios"), dict) or not data["scenarios"]:
            raise ScenarioError(f"{source} : section « scenarios » absente ou vide.")
        self.scenarios = {str(k): self._check(str(k), v, source) for k, v in data["scenarios"].items()}

    @classmethod
    def load(cls, path: str | Path | None = None) -> "ScenarioBook":
        path = Path(path) if path else DEFAULT_FILE
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ScenarioError(f"Fichier de scénarios introuvable : {path}") from exc
        except yaml.YAMLError as exc:
            raise ScenarioError(f"{path.name} : YAML illisible ({exc})") from exc
        return cls(data, path.name)

    @staticmethod
    def _check(name: str, sc, source: str) -> dict:
        where = f"{source}, scénario {name}"
        if not isinstance(sc, dict):
            raise ScenarioError(f"{where} : doit être un dictionnaire.")
        bad = set(sc) - {"label", "attack_type", "generator", "params"}
        if bad:
            raise ScenarioError(f"{where} : champ inconnu {sorted(bad)} (possibles : label, attack_type, generator, params).")
        gen = sc.get("generator")
        if gen not in GENERATORS:
            raise ScenarioError(f"{where} : générateur inconnu « {gen} » (possibles : {', '.join(GENERATORS)}).")
        if sc.get("attack_type") not in ATTACK_TYPES:
            raise ScenarioError(f"{where} : attack_type doit valoir {', '.join(sorted(ATTACK_TYPES))}.")
        params = sc.get("params") or {}
        bad = set(params) - set(GENERATORS[gen])
        if bad:
            raise ScenarioError(f"{where} ({gen}) : paramètre inconnu {sorted(bad)} "
                                f"(possibles : {', '.join(GENERATORS[gen])}).")
        p = {**GENERATORS[gen], **params}
        if not isinstance(p["count"], int) or not 1 <= p["count"] <= MAX_EVENTS:
            raise ScenarioError(f"{where} : count doit être un entier entre 1 et {MAX_EVENTS}.")
        p["interval"] = _pair(p["interval"], f"{where}, interval")
        if gen == "privilege_commands":
            if p["level"] not in LEVELS:
                raise ScenarioError(f"{where} : level doit valoir user, admin ou root.")
            if not (isinstance(p["commands"], list) and p["commands"]):
                raise ScenarioError(f"{where} : commands doit être une liste non vide.")
            if not 0 <= float(p["granted_ratio"]) <= 1:
                raise ScenarioError(f"{where} : granted_ratio doit être entre 0 et 1.")
            if p["hour"] is not None and not (isinstance(p["hour"], int) and 0 <= p["hour"] <= 23):
                raise ScenarioError(f"{where} : hour doit être une heure UTC entre 0 et 23.")
        if gen == "network_flows":
            if p["destination"] not in ("external", "internal"):
                raise ScenarioError(f"{where} : destination doit valoir external ou internal.")
            if p["ports"] != "scan" and not (isinstance(p["ports"], list) and p["ports"]
                                              and all(isinstance(x, int) and 0 < x < 65536 for x in p["ports"])):
                raise ScenarioError(f"{where} : ports doit être une liste de ports (1 à 65535) ou « scan ».")
            p["bytes"] = _pair(p["bytes"], f"{where}, bytes")
            p["requests"] = _pair(p["requests"], f"{where}, requests")
        return {"name": name, "label": sc.get("label") or name, "attack_type": sc["attack_type"],
                "generator": gen, "params": p}

    # ------------------------------------------------------------ génération
    def generate(self, name: str, ip: str | None = None, user: str | None = None, intensity: float = 1.0,
                 start: datetime | None = None, seed: int | None = None) -> list[dict]:
        if name not in self.scenarios:
            raise ScenarioError(f"Scénario inconnu « {name} » (disponibles : {', '.join(self.scenarios)}).")
        if not 0.1 <= float(intensity) <= 10:
            raise ScenarioError("L'intensité doit être comprise entre 0,1 et 10.")
        sc, r = self.scenarios[name], random.Random(seed)
        p = sc["params"]
        count = max(1, min(MAX_EVENTS, round(p["count"] * float(intensity))))
        sid = f"inject-{name}-{uuid.uuid4().hex[:6]}"
        t = start or datetime.now(timezone.utc).replace(microsecond=0)
        if sc["generator"] == "privilege_commands" and p["hour"] is not None:
            t = t.replace(hour=p["hour"], minute=r.randint(0, 20), second=0)
        events = []

        def add(kind, **fields):
            events.append({"type": kind, "timestamp": _iso(t), **fields, "label": sc["attack_type"], "scenario_id": sid})

        if sc["generator"] == "auth_failures":
            src = lab_ip(ip, "IP source") if ip else f"{ATTACKER_NET}.{r.randint(2, 250)}"
            target = check_user(user) if user else r.choice(list(EMPLOYEES))
            pool = [target] + [u for u in list(EMPLOYEES) + ["root", "admin", "test", "oracle", "guest"] if u != target]
            for n in range(count):
                account = pool[n % len(pool)] if p["rotate_users"] else target
                add("auth", user=account, src_ip=src, status="failure")
                t += timedelta(seconds=r.uniform(*p["interval"]))
            if p["success_at_end"]:
                add("auth", user=target, src_ip=src, status="success")
        elif sc["generator"] == "privilege_commands":
            account = check_user(user) if user else r.choice(list(EMPLOYEES))
            for _ in range(count):
                cmd = r.choice(p["commands"]).replace("{user}", account)
                add("privilege", user=account, command=cmd, required_level=p["level"],
                    granted=r.random() < float(p["granted_ratio"]))
                t += timedelta(seconds=r.uniform(*p["interval"]))
        else:
            src = lab_ip(ip, "IP source") if ip else r.choice(list(EMPLOYEES.values()))
            dst = f"{EXTERNAL_NET}.{r.randint(2, 250)}" if p["destination"] == "external" else r.choice(list(SERVERS.values()))
            ports = r.sample(range(1, 10_000), min(count, 9_999)) if p["ports"] == "scan" else None
            for n in range(count):
                add("network", src_ip=src, dst_ip=dst, dst_port=ports[n % len(ports)] if ports else r.choice(p["ports"]),
                    protocol="tcp", bytes_out=r.randint(int(p["bytes"][0]), int(p["bytes"][1])),
                    bytes_in=r.randint(1_000, 20_000) if p["destination"] == "external" else r.randint(0, 120), requests=r.randint(int(p["requests"][0]), int(p["requests"][1])))
                t += timedelta(seconds=r.uniform(*p["interval"]))
        return events


def scenarios_from_config(cfg: dict | None) -> ScenarioBook:
    return ScenarioBook.load((cfg or {}).get("paths", {}).get("scenarios"))


def check_lines(lines: list[str], networks=None) -> tuple[list[str], list[str]]:
    """Fichier personnalisé : garde les lignes dont toutes les adresses sont du laboratoire."""
    kept, refused = [], []
    for n, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except ValueError:
            kept.append(raw)            # le parseur la rejettera et la comptera, comme le flux simulé
            continue
        try:
            for key in ("src_ip", "dst_ip"):
                if isinstance(record, dict) and record.get(key):
                    lab_ip(record[key], key, networks)
        except ScenarioError as exc:
            refused.append(f"ligne {n} : {exc}")
            continue
        kept.append(raw)
    return kept, refused


def inject(agent, lines: list[str], operator: str, origin: str, networks=None) -> dict:
    """Envoie des lignes JSON dans l'agent et scelle l'injection dans le journal d'audit."""
    kept, refused = check_lines(lines, networks)
    before = agent.parse_stats.rejected
    created = agent.ingest_lines(kept)
    result = {"origin": origin, "lines": len(kept), "refused": refused,
              "invalid": agent.parse_stats.rejected - before, "incidents": [i["incident_id"] for i in created]}
    agent.store.append_audit("injection", None, operator=operator, decision="inject",
                             raw_log={"origin": origin, "lines": len(kept), "refused": len(refused)},
                             comment=f"injection de laboratoire « {origin} » : {len(kept)} événement(s), "
                                     f"{len(created)} incident(s) ouvert(s)"
                                     + (f", {len(refused)} ligne(s) refusée(s)" if refused else ""))
    return result
