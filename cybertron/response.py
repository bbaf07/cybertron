"""Réponses réelles (mode « real ») : blocage d'IP par pare-feu et verrouillage de compte.

Par défaut, ``response.mode`` vaut ``simulated`` : les playbooks inscrivent seulement leurs actions dans
la base, comme avant. En mode ``real``, les étapes ``block_ip``, ``quarantine`` et ``lock_account``
exécutent en plus une commande système, sur la machine de CyberTron (``target.host: local``) ou sur la
machine protégée par SSH (clé dédiée) :

* blocage d'IP : nftables (table ``inet cybertron``, ensembles ``bloques4`` et ``bloques6``), sinon iptables ;
* verrouillage de compte : ``usermod -L`` (et expiration du compte, car ``-L`` seul laisse passer les clés SSH).

Garde-fous, vérifiés avant toute commande :

* ``lab.mode`` doit valoir ``lab`` (vérifié au chargement de la configuration) ;
* l'IP à bloquer doit appartenir au réseau du laboratoire (``lab.networks``, 10.0.0.0/8 par défaut compris) ;
* liste blanche : jamais de blocage de la boucle locale, de la machine visée, de CyberTron ou des IP
  d'administration (``response.whitelist.ips``), jamais de verrouillage de ``root`` ni des comptes listés ;
* ``dry_run: true`` : la commande est construite et journalisée, mais pas exécutée ;
* délai maximal par commande (``timeout_seconds``) ;
* chaque action (exécutée, à blanc, refusée, en échec, annulée) est scellée dans le journal d'audit
  et peut être annulée (``python -m cybertron annuler <action>`` ou bouton du tableau de bord).

La validation humaine des playbooks est inchangée : une étape ``requires_human`` n'appelle ce module
qu'après la décision signée d'un analyste.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import shutil
import subprocess
import uuid
from typing import Callable

from .labnet import LabNetworkError, in_networks, lab_networks
from .store import Store, utc_now

MODES = ("simulated", "real")
FIREWALLS = ("auto", "nftables", "iptables")
TABLE, SET4, SET6, CHAIN, FORWARD = "cybertron", "bloques4", "bloques6", "entree", "transit"
USER_RE = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")
KIND_FR = {"block_ip": "blocage de l'IP", "lock_account": "verrouillage du compte"}
DEFAULTS = {
    "mode": "simulated",
    "dry_run": True,
    "timeout_seconds": 10,
    "firewall": "auto",
    "sudo": False,
    "lock_expire": True,
    "target": {"host": "local", "user": "", "key_path": "", "port": 22,
               "ssh_options": ["BatchMode=yes", "ConnectTimeout=5", "StrictHostKeyChecking=accept-new"]},
    "whitelist": {"ips": [], "users": ["root"]},
}


class ResponseConfigError(ValueError):
    """Section ``response`` invalide : le message dit quoi corriger."""


class ResponseRefused(ValueError):
    """Action refusée par un garde-fou (liste blanche, hors laboratoire, valeur invalide)."""


def settings(cfg: dict) -> dict:
    raw = (cfg or {}).get("response") or {}
    out = {**DEFAULTS, **raw}
    out["target"] = {**DEFAULTS["target"], **(raw.get("target") or {})}
    out["whitelist"] = {**DEFAULTS["whitelist"], **(raw.get("whitelist") or {})}
    return out


def check_response_config(cfg: dict) -> dict:
    """Validation au démarrage (appelée par ``load_config``)."""
    s = settings(cfg)
    if s["mode"] not in MODES:
        raise ResponseConfigError(f"response.mode doit valoir simulated ou real (reçu « {s['mode']} »).")
    if s["firewall"] not in FIREWALLS:
        raise ResponseConfigError(f"response.firewall doit valoir auto, nftables ou iptables (reçu « {s['firewall']} »).")
    if not isinstance(s["dry_run"], bool):
        raise ResponseConfigError("response.dry_run doit valoir true ou false.")
    try:
        if float(s["timeout_seconds"]) <= 0 or float(s["timeout_seconds"]) > 120:
            raise ValueError
    except (TypeError, ValueError):
        raise ResponseConfigError("response.timeout_seconds doit être compris entre 0 et 120 secondes.") from None
    host = str(s["target"].get("host") or "local").strip()
    if host != "local":
        try:
            nets = lab_networks(cfg)
        except LabNetworkError as exc:
            raise ResponseConfigError(str(exc)) from exc
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise ResponseConfigError("response.target.host : indiquez « local » ou l'adresse IP de la machine "
                                      "protégée (pas de nom d'hôte, pour vérifier qu'elle est dans le labo).") from None
        if not in_networks(host, nets):
            raise ResponseConfigError(f"response.target.host {host} sort du réseau du laboratoire (lab.networks).")
        if s["mode"] == "real" and not (s["target"].get("user") and s["target"].get("key_path")):
            raise ResponseConfigError("response.target : user et key_path (clé SSH dédiée) sont obligatoires "
                                      "pour agir sur une machine distante.")
    for value in s["whitelist"].get("ips") or []:   # la liste blanche peut contenir n'importe quelle adresse
        try:
            ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError:
            raise ResponseConfigError(f"response.whitelist.ips : adresse invalide « {value} ».") from None
    return s


def _net(value):
    return ipaddress.ip_network(str(value).strip(), strict=False)


class ResponseExecutor:
    """Construit, contrôle, exécute (ou non) et journalise les actions réelles."""

    def __init__(self, cfg: dict, store: Store, run: Callable = subprocess.run, which: Callable = shutil.which):
        self.cfg = cfg
        self.store = store
        self.s = check_response_config(cfg)
        self._run = run
        self._which = which
        self.host = str(self.s["target"].get("host") or "local").strip()
        self.timeout = float(self.s["timeout_seconds"])
        self.dry_run = bool(self.s["dry_run"])

    # ------------------------------------------------------------- état
    @property
    def real(self) -> bool:
        return self.s["mode"] == "real"

    def describe(self) -> str:
        if not self.real:
            return "simulé (aucune commande système)"
        where = "machine locale" if self.host == "local" else f"{self.s['target']['user']}@{self.host} (SSH)"
        return f"réel sur {where}" + (", essai à blanc (dry_run)" if self.dry_run else "")

    # ------------------------------------------------------- garde-fous
    def protected_networks(self) -> list:
        nets = [_net("127.0.0.0/8"), _net("::1/128")]
        nets += [_net(v) for v in self.s["whitelist"].get("ips") or []]
        if self.host != "local":
            nets.append(_net(self.host))
        return nets

    def check_ip(self, ip: str) -> str:
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            raise ResponseRefused(f"adresse IP invalide : {ip}") from None
        if not in_networks(str(addr), lab_networks(self.cfg)):
            raise ResponseRefused(f"{addr} est hors du réseau du laboratoire (lab.networks) : blocage refusé")
        if any(addr.version == n.version and addr in n for n in self.protected_networks()):
            raise ResponseRefused(f"{addr} est sur la liste blanche (administration, CyberTron ou machine visée) : "
                                  "blocage refusé")
        return str(addr)

    def check_user(self, user: str) -> str:
        name = str(user or "").strip()
        if not USER_RE.fullmatch(name):
            raise ResponseRefused(f"nom de compte invalide : {user!r}")
        if name in {str(u).strip() for u in self.s["whitelist"].get("users") or []} | {"root"}:
            raise ResponseRefused(f"le compte {name} est sur la liste blanche : verrouillage refusé")
        return name

    # ---------------------------------------------------- commandes
    def firewall(self) -> str:
        fw = self.s["firewall"]
        if fw != "auto":
            return fw
        if self.host == "local":
            if self._which("nft"):
                return "nftables"
            return "iptables" if self._which("iptables") else "nftables"
        if self.dry_run:
            return "nftables"
        try:
            probe = self._run(self._wrap([["sh", "-c", "command -v nft"]]), capture_output=True, text=True,
                              timeout=self.timeout, check=False)
            return "nftables" if probe.returncode == 0 else "iptables"
        except (OSError, subprocess.TimeoutExpired):
            return "nftables"

    @staticmethod
    def nft_setup() -> list[list[str]]:
        return [
            ["nft", "add", "table", "inet", TABLE],
            ["nft", "add", "set", "inet", TABLE, SET4, "{", "type", "ipv4_addr", ";", "}"],
            ["nft", "add", "set", "inet", TABLE, SET6, "{", "type", "ipv6_addr", ";", "}"],
            ["nft", "add", "chain", "inet", TABLE, CHAIN, "{", "type", "filter", "hook", "input", "priority", "-10",
             ";", "policy", "accept", ";", "}"],
            ["nft", "flush", "chain", "inet", TABLE, CHAIN],
            ["nft", "add", "rule", "inet", TABLE, CHAIN, "ip", "saddr", f"@{SET4}", "drop"],
            ["nft", "add", "rule", "inet", TABLE, CHAIN, "ip6", "saddr", f"@{SET6}", "drop"],
            # Trafic transmis à un conteneur (DVWA sous Docker) : il passe par forward, pas par input
            ["nft", "add", "chain", "inet", TABLE, FORWARD, "{", "type", "filter", "hook", "forward", "priority", "-10",
             ";", "policy", "accept", ";", "}"],
            ["nft", "flush", "chain", "inet", TABLE, FORWARD],
            ["nft", "add", "rule", "inet", TABLE, FORWARD, "ip", "saddr", f"@{SET4}", "drop"],
            ["nft", "add", "rule", "inet", TABLE, FORWARD, "ip6", "saddr", f"@{SET6}", "drop"],
        ]

    def lift_all_bans(self) -> dict:
        """Leve TOUS les blocages d'IP (y compris les bans \"fantomes\" non suivis en base) :
        on purge les chaines nftables de CyberTron. Les chaines sont (re)creees si besoin, puis
        videes de leurs regles de drop. En mode simule, ne fait rien. Idempotent et sans danger.
        Le moteur reconstruit les regles au prochain blocage reel."""
        if not self.real:
            return {"status": "skipped", "output": "mode simule"}
        cmds = [
            ["nft", "add", "table", "inet", TABLE],
            ["nft", "add", "chain", "inet", TABLE, CHAIN, "{", "type", "filter", "hook", "input",
             "priority", "-10", ";", "policy", "accept", ";", "}"],
            ["nft", "flush", "chain", "inet", TABLE, CHAIN],
            ["nft", "add", "chain", "inet", TABLE, FORWARD, "{", "type", "filter", "hook", "forward",
             "priority", "-10", ";", "policy", "accept", ";", "}"],
            ["nft", "flush", "chain", "inet", TABLE, FORWARD],
        ]
        return self._execute(cmds)

    def block_commands(self, ip: str, backend: str) -> tuple[list[list[str]], list[list[str]]]:
        """(commandes de blocage, commandes d'annulation) pour une IP déjà contrôlée."""
        v6 = ipaddress.ip_address(ip).version == 6
        if backend == "nftables":
            s = SET6 if v6 else SET4
            return (self.nft_setup() + [["nft", "add", "element", "inet", TABLE, s, "{", ip, "}"]],
                    [["nft", "delete", "element", "inet", TABLE, s, "{", ip, "}"]])
        tool = "ip6tables" if v6 else "iptables"
        rule = ["INPUT", "-s", ip, "-m", "comment", "--comment", "cybertron", "-j", "DROP"]
        return [[tool, "-I", *rule]], [[tool, "-D", *rule]]

    def lock_commands(self, user: str) -> tuple[list[list[str]], list[list[str]]]:
        if self.s["lock_expire"]:
            return [["usermod", "-L", "-e", "1", user]], [["usermod", "-U", "-e", "", user]]
        return [["usermod", "-L", user]], [["usermod", "-U", user]]

    def _wrap(self, cmds: list[list[str]]) -> list[str]:
        """Une seule ligne de commande : locale (une commande) ou distante (SSH, commandes enchaînées)."""
        if self.s["sudo"]:
            cmds = [["sudo", "-n", *c] for c in cmds]
        if self.host == "local":
            if len(cmds) == 1:
                return cmds[0]
            return ["sh", "-c", " && ".join(shlex.join(c) for c in cmds)]
        t = self.s["target"]
        argv = ["ssh", "-i", str(t["key_path"]), "-p", str(int(t.get("port") or 22))]
        for opt in t.get("ssh_options") or []:
            argv += ["-o", str(opt)]
        return argv + [f"{t['user']}@{self.host}", " && ".join(shlex.join(c) for c in cmds)]

    def _execute(self, cmds: list[list[str]]) -> dict:
        argv = self._wrap(cmds)
        if self.dry_run:
            return {"status": "dry_run", "argv": argv, "returncode": None, "output": ""}
        try:
            r = self._run(argv, capture_output=True, text=True, timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            return {"status": "failed", "argv": argv, "returncode": None,
                    "output": f"délai dépassé ({self.timeout:g} s)"}
        except OSError as exc:
            return {"status": "failed", "argv": argv, "returncode": None, "output": f"commande introuvable : {exc}"}
        out = ((r.stdout or "") + (r.stderr or "")).strip()[:500]
        return {"status": "executed" if r.returncode == 0 else "failed", "argv": argv,
                "returncode": r.returncode, "output": out}

    # ---------------------------------------------------------- actions
    def block_ip(self, ip: str, incident_id: str | None, operator: str = "agent") -> dict:
        try:
            ip = self.check_ip(ip)
        except ResponseRefused as exc:
            return self._refused("block_ip", str(ip), incident_id, operator, str(exc))
        active = self.store.active_real_action("block_ip", ip, self.host, self.dry_run)
        if active:
            # Le pare-feu a pu être vidé hors de CyberTron (reboot de la cible, flush) : on ré-applique
            # la règle (idempotente, nft_setup fait flush+add) pour que l'IP soit réellement bloquée,
            # même si la base la croyait déjà bloquée.
            if not self.dry_run:
                backend = self.firewall()
                do, _ = self.block_commands(ip, backend)
                self._execute(do)
            return {**active, "text": f"IP {ip} déjà bloquée (action {active['action_id']}) — règle réappliquée"}
        backend = self.firewall()
        do, undo = self.block_commands(ip, backend)
        return self._act("block_ip", ip, incident_id, operator, backend, do, undo, f"IP {ip} bloquée")

    def lock_account(self, user: str, incident_id: str | None, operator: str = "agent") -> dict:
        try:
            user = self.check_user(user)
        except ResponseRefused as exc:
            return self._refused("lock_account", str(user), incident_id, operator, str(exc))
        active = self.store.active_real_action("lock_account", user, self.host, self.dry_run)
        if active:
            return {**active, "text": f"compte {user} déjà verrouillé (action {active['action_id']})"}
        do, undo = self.lock_commands(user)
        return self._act("lock_account", user, incident_id, operator, "usermod", do, undo, f"compte {user} verrouillé")

    def rollback(self, action_id: str, operator: str) -> dict:
        """Annule une action exécutée (ou à blanc) : déblocage de l'IP, déverrouillage du compte."""
        if not operator or not str(operator).strip():
            raise ValueError("Identifiant de l'opérateur obligatoire pour annuler une action.")
        action = self.store.get_real_action(action_id)
        if action is None:
            raise KeyError(action_id)
        if action["status"] not in ("executed", "dry_run"):
            raise ValueError(f"L'action {action_id} ne peut pas être annulée (statut {action['status']}).")
        res = {"status": "dry_run", "argv": self._wrap(action["rollback"]), "returncode": None, "output": ""} \
            if action["dry_run"] else self._execute(action["rollback"])
        ok = res["status"] in ("executed", "dry_run")
        if not ok and action["kind"] == "block_ip" and any(
                m in (res.get("output") or "")
                for m in ("No such file or directory", "does not exist", "matching rule")):
            # nftables a deja ete vide hors de CyberTron (reboot, flush) : la cible n'est plus
            # bloquee, donc l'annulation a de fait reussi.
            res["status"] = "executed"
            res["output"] = ((res.get("output") or "") + " | cible deja debloquee : annulation consideree comme reussie").strip()
            ok = True
        if ok:
            self.store.update_real_action(action_id, status="rolled_back", rolled_back_at=utc_now(),
                                          rolled_back_by=str(operator).strip())
        what = "déblocage de l'IP" if action["kind"] == "block_ip" else "déverrouillage du compte"
        text = f"{what} {action['target']} : " + ("fait" if res["status"] == "executed" else
                                                  "essai à blanc" if res["status"] == "dry_run" else
                                                  f"échec ({res['output']})")
        self.store.append_audit("real_rollback", action["incident_id"], operator=str(operator).strip(),
                                decision=res["status"], action_taken=text,
                                detection={"action_id": action_id, "kind": action["kind"], "target": action["target"],
                                           "host": action["host"], "command": res["argv"],
                                           "returncode": res["returncode"], "output": res["output"]},
                                comment=f"annulation de l'action {action_id}")
        return {**(self.store.get_real_action(action_id) or {}), "ok": ok, "text": text, "result": res}

    # ------------------------------------------------------------ outils
    def _act(self, kind, target, incident_id, operator, backend, do, undo, label) -> dict:
        res = self._execute(do)
        suffix = {"executed": f"(réel, {backend})", "dry_run": f"(essai à blanc, {backend} : commande non exécutée)",
                  "failed": f"(échec {backend} : {res['output'] or res['returncode']})"}[res["status"]]
        text = f"{label} {suffix}" if res["status"] != "failed" else f"{KIND_FR[kind]} {target} : {suffix}"
        return self._record(kind, target, incident_id, operator, backend, res, undo, text)

    def _refused(self, kind, target, incident_id, operator, reason) -> dict:
        res = {"status": "refused", "argv": [], "returncode": None, "output": reason}
        return self._record(kind, target, incident_id, operator, "", res, [], f"action refusée : {reason}")

    def _record(self, kind, target, incident_id, operator, backend, res, undo, text) -> dict:
        action = {"action_id": f"ACT-{uuid.uuid4().hex[:8].upper()}", "created_at": utc_now(),
                  "incident_id": incident_id, "kind": kind, "target": target, "host": self.host,
                  "backend": backend, "dry_run": int(self.dry_run), "status": res["status"],
                  "command": res["argv"], "rollback": undo, "output": res["output"], "operator": operator}
        self.store.add_real_action(action)
        self.store.append_audit("real_action", incident_id, operator=operator, decision=res["status"],
                                action_taken=text,
                                detection={"action_id": action["action_id"], "kind": kind, "target": target,
                                           "host": self.host, "backend": backend, "dry_run": self.dry_run,
                                           "command": res["argv"], "rollback": undo,
                                           "returncode": res["returncode"], "output": res["output"]},
                                comment=f"mode réel : {text}")
        return {**action, "text": text}
