"""Playbooks SOAR et table de décision (doc. technique §6.1 et §7.2).

Les playbooks et la table de décision sont décrits dans ``config/playbooks.yaml`` : on ajoute un
playbook ou une règle de correspondance sans toucher au code. Le fichier est validé au chargement
(étape inconnue, paramètre inconnu, playbook introuvable : erreur claire).

L'agent choisit le playbook avec la première règle de ``selection`` qui correspond à la détection
(type d'attaque, règle, détecteur, gravité, confiance) : ni le ML ni le LLM ne peuvent inventer une
réponse. Un playbook enchaîne des étapes composables (alerte, blocage d'IP, quarantaine, verrouillage
de compte, ticket, notification, escalade, rapport). Par défaut (``response.mode: simulated``), elles
sont seulement inscrites dans la base CyberTron. En mode ``real``, le blocage d'IP, la quarantaine et le
verrouillage de compte appellent en plus ``cybertron.response`` (pare-feu, ``usermod -L``), avec liste
blanche, essai à blanc, annulation et audit.

Supervision humaine : une étape marquée ``requires_human`` attend la décision signée d'un analyste
(l'incident passe en ``PENDING_HUMAN_VALIDATION``). Les étapes sans validation, comme l'alerte, partent
tout de suite pour que l'analyste voie l'incident immédiatement.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .store import Store

# Statuts du cycle de vie d'un incident
AUTO_EXECUTED = "AUTO_EXECUTED"
PENDING = "PENDING_HUMAN_VALIDATION"
EXECUTED = "EXECUTED"
REJECTED = "REJECTED"
ESCALATED = "ESCALATED"

SEVERITIES = ["Critique", "Élevé", "Moyen", "Faible"]
ATTACK_TYPES = ["brute_force", "privilege_abuse", "abnormal_traffic", "sql_injection", "xss_reflected",
                "web_anomaly", "file_inclusion"]
AUTO, HUMAN = "automatique", "validation humaine"
DEFAULT_FILE = Path(__file__).resolve().parent.parent / "config" / "playbooks.yaml"

# Étapes connues : libellé lisible et paramètres admis (avec leurs valeurs par défaut)
STEP_TYPES: dict[str, dict] = {
    "alert": {"label": "alerte dans le tableau de bord", "params": {}},
    "block_ip": {"label": "blocage simulé de l'IP source", "params": {}},
    "quarantine": {"label": "isolation simulée du compte", "params": {"target": "auto"}},
    "lock_account": {"label": "verrouillage simulé du compte", "params": {"target": "auto"}},
    "ticket": {"label": "ticket", "params": {"priority": "auto", "assignee": "analyste SOC"}},
    "notification": {"label": "notification", "params": {"recipient": "analyste SOC", "channel": "tableau de bord"}},
    "escalate": {"label": "escalade", "params": {"to": "responsable SOC"}},
    "report": {"label": "rapport post-incident", "params": {}},
}
CONTAINMENT = {"quarantine", "lock_account"}          # un humain qui valide ces étapes isole une ressource
PRIORITIES = {"P1", "P2", "P3", "auto"}
TARGETS = {"auto", "entity", "targeted_user"}
WHEN_KEYS = {"attack_type", "trigger", "detector", "severity", "min_confidence", "entity_type", "high_impact"}


class _Blank(dict):
    def __missing__(self, key):
        return "?"


class PlaybookConfigError(ValueError):
    """Fichier de playbooks invalide : le message dit où et pourquoi."""


def _as_list(value) -> list:
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def _step_text(step: dict) -> str:
    action = step["action"]
    if action == "ticket":
        priority = "prioritaire" if step["priority"] == "auto" else step["priority"]
        return f"ticket {priority} ({step['assignee']})"
    if action == "notification":
        return f"notification ({step['recipient']})"
    if action == "escalate":
        return f"escalade ({step['to']}) : ticket P1 + notification"
    return STEP_TYPES[action]["label"]


class PlaybookBook:
    """Playbooks et règles de correspondance, validés au chargement."""

    def __init__(self, data: dict, source: str = "playbooks"):
        self.source = source
        if not isinstance(data, dict):
            raise PlaybookConfigError(f"{source} : le fichier doit contenir un dictionnaire YAML.")
        unknown = set(data) - {"version", "playbooks", "selection"}
        if unknown:
            raise PlaybookConfigError(f"{source} : section inconnue {sorted(unknown)} "
                                      "(sections possibles : version, playbooks, selection).")
        self.playbooks: dict[str, dict] = {}
        for pid, pb in (data.get("playbooks") or {}).items():
            self.playbooks[str(pid)] = self._check_playbook(str(pid), pb)
        if not self.playbooks:
            raise PlaybookConfigError(f"{source} : aucun playbook défini.")
        self.rules = [self._check_rule(n, r) for n, r in enumerate(data.get("selection") or [], start=1)]
        general = [r for r in self.rules if set(r["when"]) <= {"attack_type"}]
        for attack in ATTACK_TYPES:   # chaque type d'attaque doit avoir une réponse, quelle que soit la détection
            if not any(attack in r["when"].get("attack_type", [attack]) for r in general):
                raise PlaybookConfigError(
                    f"{source} : aucune règle générale pour « {attack} » (ajoutez une règle "
                    f"« when: {{attack_type: {attack}}} » en fin de selection).")

    @classmethod
    def load(cls, path: str | Path | None = None) -> "PlaybookBook":
        path = Path(path) if path else DEFAULT_FILE
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except FileNotFoundError as exc:
            raise PlaybookConfigError(f"Fichier de playbooks introuvable : {path}") from exc
        except yaml.YAMLError as exc:
            raise PlaybookConfigError(f"{path.name} : YAML illisible ({exc})") from exc
        return cls(data, source=path.name)

    # ------------------------------------------------------------- validation
    def _check_playbook(self, pid: str, pb) -> dict:
        where = f"{self.source}, playbook {pid}"
        if not isinstance(pb, dict):
            raise PlaybookConfigError(f"{where} : doit être un dictionnaire (name, steps).")
        unknown = set(pb) - {"name", "description", "steps"}
        if unknown:
            raise PlaybookConfigError(f"{where} : champ inconnu {sorted(unknown)} (champs possibles : name, description, steps).")
        steps_in = pb.get("steps")
        if not isinstance(steps_in, list) or not steps_in:
            raise PlaybookConfigError(f"{where} : « steps » doit être une liste non vide.")
        steps = []
        for n, step in enumerate(steps_in, start=1):
            at = f"{where}, étape {n}"
            if isinstance(step, str):
                step = {"action": step}
            if not isinstance(step, dict) or "action" not in step:
                raise PlaybookConfigError(f"{at} : chaque étape doit avoir une « action ».")
            action = step["action"]
            if action not in STEP_TYPES:
                raise PlaybookConfigError(f"{at} : action inconnue « {action} » "
                                          f"(actions possibles : {', '.join(STEP_TYPES)}).")
            allowed = set(STEP_TYPES[action]["params"]) | {"action", "requires_human"}
            bad = set(step) - allowed
            if bad:
                raise PlaybookConfigError(f"{at} ({action}) : paramètre inconnu {sorted(bad)} "
                                          f"(paramètres possibles : {', '.join(sorted(allowed - {'action'}))}).")
            if not isinstance(step.get("requires_human", False), bool):
                raise PlaybookConfigError(f"{at} ({action}) : requires_human doit valoir true ou false.")
            full = {"action": action, "requires_human": bool(step.get("requires_human", False)),
                    **{k: step.get(k, v) for k, v in STEP_TYPES[action]["params"].items()}}
            if action == "ticket" and full["priority"] not in PRIORITIES:
                raise PlaybookConfigError(f"{at} (ticket) : priorité « {full['priority']} » invalide "
                                          f"(possibles : {', '.join(sorted(PRIORITIES))}).")
            if action in CONTAINMENT and full["target"] not in TARGETS:
                raise PlaybookConfigError(f"{at} ({action}) : target « {full['target']} » invalide "
                                          f"(possibles : {', '.join(sorted(TARGETS))}).")
            steps.append(full)
        if steps[0]["action"] == "alert" and steps[0]["requires_human"]:
            raise PlaybookConfigError(f"{where} : l'alerte ne peut pas attendre une validation humaine.")
        auto = [_step_text(s) for s in steps if not s["requires_human"]]
        held = [_step_text(s) for s in steps if s["requires_human"]]
        action = " + ".join(auto) + (f", puis après validation humaine : {' + '.join(held)}" if held else "")
        return {"id": pid, "name": str(pb.get("name") or pid), "description": pb.get("description"),
                "steps": steps, "requires_human": bool(held), "action": action}

    def _check_rule(self, n: int, rule) -> dict:
        where = f"{self.source}, règle de selection n° {n}"
        if not isinstance(rule, dict) or set(rule) - {"when", "playbook", "reason"} or "playbook" not in rule:
            raise PlaybookConfigError(f"{where} : format attendu « when: {{…}} », « playbook: PB-… » "
                                      "et, au choix, « reason: … ».")
        if rule["playbook"] not in self.playbooks:
            raise PlaybookConfigError(f"{where} : playbook « {rule['playbook']} » introuvable "
                                      f"(définis : {', '.join(self.playbooks)}).")
        when = rule.get("when") or {}
        if not isinstance(when, dict):
            raise PlaybookConfigError(f"{where} : « when » doit être un dictionnaire.")
        bad = set(when) - WHEN_KEYS
        if bad:
            raise PlaybookConfigError(f"{where} : critère inconnu {sorted(bad)} "
                                      f"(critères possibles : {', '.join(sorted(WHEN_KEYS))}).")
        out = {}
        for key, value in when.items():
            if key == "min_confidence":
                out[key] = float(value)
                continue
            if key == "high_impact":
                if not isinstance(value, bool):
                    raise PlaybookConfigError(f"{where} : high_impact doit valoir true ou false.")
                out[key] = value
                continue
            values = [str(v) for v in _as_list(value)]
            if key == "attack_type" and set(values) - set(ATTACK_TYPES):
                raise PlaybookConfigError(f"{where} : type d'attaque inconnu {sorted(set(values) - set(ATTACK_TYPES))}.")
            if key == "severity" and set(values) - set(SEVERITIES):
                raise PlaybookConfigError(f"{where} : gravité inconnue {sorted(set(values) - set(SEVERITIES))} "
                                          f"(possibles : {', '.join(SEVERITIES)}).")
            if key == "detector" and set(values) - {"signature", "ml"}:
                raise PlaybookConfigError(f"{where} : détecteur inconnu (possibles : signature, ml).")
            out[key] = values
        reason = rule.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise PlaybookConfigError(f"{where} : « reason » doit être un texte.")
        return {"when": out, "playbook": rule["playbook"], "reason": (reason or "").strip()}

    # ---------------------------------------------------------------- choix
    def select(self, attack_type: str, trigger: str = "", detector: str = "", severity: str = "",
               confidence: float = 1.0, entity_type: str = "", high_impact: bool = False) -> dict:
        """Table de décision : la première règle qui correspond donne le playbook."""
        return self.match(attack_type, trigger, detector, severity, confidence, entity_type, high_impact)[0]

    def match(self, attack_type: str, trigger: str = "", detector: str = "", severity: str = "",
              confidence: float = 1.0, entity_type: str = "", high_impact: bool = False) -> tuple[dict, dict]:
        """(playbook, règle de selection retenue)."""
        triggers = set(str(trigger).split(" + ")) if trigger else set()
        facts = {"attack_type": attack_type, "detector": detector, "severity": severity, "entity_type": entity_type}
        for rule in self.rules:
            ok = True
            for key, wanted in rule["when"].items():
                if key == "min_confidence":
                    ok = confidence >= wanted
                elif key == "high_impact":
                    ok = bool(high_impact) == wanted
                elif key == "trigger":
                    ok = bool(triggers & set(wanted))
                else:
                    ok = facts[key] in wanted
                if not ok:
                    break
            if ok:
                return self.playbooks[rule["playbook"]], rule
        raise KeyError(f"aucun playbook pour {attack_type}")

    @staticmethod
    def decision(playbook: dict, rule: dict | None, **facts) -> tuple[str, str]:
        """Matrice de décision graduée : (mode, raison affichée dans le tableau de bord et l'audit).

        Le mode découle du playbook : « automatique » si aucune étape n'attend un humain, sinon
        « validation humaine ». La raison vient de la règle (``reason``, champs {risk}, {confidence},
        {entity}, {trigger}, {severity} remplacés) ; à défaut, une raison générique."""
        mode = HUMAN if playbook.get("requires_human") else AUTO
        text = (rule or {}).get("reason") or ""
        if text:
            try:
                text = text.format_map(_Blank(facts))
            except (ValueError, IndexError):
                pass                       # accolade mal formée dans la raison : texte laissé tel quel
        else:
            text = ("une étape du playbook attend la décision signée d'un analyste" if mode == HUMAN else
                    "aucune étape du playbook n'attend de validation humaine")
        return mode, text

    def get(self, playbook_id: str) -> dict:
        return self.playbooks[playbook_id]

    def decisions(self, playbook_id: str) -> dict[str, str]:
        """Décisions humaines proposées pour un playbook, avec leur libellé."""
        pb = self.playbooks.get(playbook_id)
        held = [s for s in (pb["steps"] if pb else []) if s["requires_human"]]
        if held and all(s["action"] == "quarantine" for s in held):
            approve = "Mettre en quarantaine"
        elif held:
            approve = "Valider : " + " + ".join(_step_text(s) for s in held)
        else:
            approve = "Valider"
        return {"approve": approve, "reject": "Rejeter, faux positif", "escalate": "Escalader au responsable SOC"}


_DEFAULT: PlaybookBook | None = None


def default_book() -> PlaybookBook:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = PlaybookBook.load()
    return _DEFAULT


def book_from_config(cfg: dict | None) -> PlaybookBook:
    path = (cfg or {}).get("paths", {}).get("playbooks")
    return PlaybookBook.load(path) if path else default_book()


def select_playbook(attack_type: str, trigger: str = "", detector: str = "", severity: str = "",
                    confidence: float = 1.0, entity_type: str = "", book: PlaybookBook | None = None) -> dict:
    """Compatibilité : choix du playbook dans la table par défaut (ou celle fournie)."""
    return (book or default_book()).select(attack_type, trigger, detector, severity, confidence, entity_type)


def severity(attack_type: str, trigger: str, confidence: float) -> str:
    if attack_type == "sql_injection":
        return "Critique"          # lecture ou modification de la base de données
    if attack_type == "xss_reflected":
        return "Élevé"             # vol de session des utilisateurs du site
    if attack_type == "file_inclusion":
        return "Critique"          # lecture de fichiers systeme sensibles (/etc/passwd)
    if attack_type == "web_anomaly":
        return "Critique" if confidence >= 0.9 else "Élevé" if confidence >= 0.75 else "Moyen"
    if attack_type == "brute_force":
        if trigger == "R-WEB-BF":
            return "Élevé"
        if trigger == "R-BF-02":
            return "Critique"      # un succès après la rafale : compte peut-être compromis
        if trigger == "R-BF-01":
            return "Élevé"
        return "Élevé" if confidence >= 0.85 else "Moyen"
    if attack_type == "privilege_abuse":
        if trigger == "R-PA-02":
            return "Critique"      # ajout à un groupe admin ou compte UID 0 : persistance
        return "Critique" if confidence >= 0.8 else "Élevé"
    if trigger in ("R-TR-01", "R-TR-02"):
        return "Élevé"
    if confidence >= 0.8:
        return "Élevé"
    return "Moyen" if confidence >= 0.65 else "Faible"


class PlaybookRunner:
    """Exécute les étapes d'un playbook (simulées) et la décision humaine."""

    def __init__(self, store: Store, book: PlaybookBook | None = None, reports_dir: str | Path | None = None,
                 responder=None):
        self.store = store
        self.responder = responder if responder is not None and getattr(responder, "real", False) else None
        self.book = book or default_book()
        self.reports_dir = Path(reports_dir) if reports_dir else None

    def trigger(self, incident: dict, playbook: dict | None = None, skip: list[dict] | None = None) -> tuple[str, str]:
        """Déclenche les étapes sans validation ; retourne (statut, action réellement exécutée).

        ``skip`` : étapes déjà exécutées (mise à jour d'un incident vers un playbook plus complet)."""
        pb = playbook or self.book.get(incident["playbook"])
        done = [self._run(s, incident) for s in pb["steps"] if not s["requires_human"] and s not in (skip or [])]
        done = [d for d in done if d]
        held = [s for s in pb["steps"] if s["requires_human"]]
        text = " + ".join(done)
        if held:
            waiting = " + ".join(_step_text(s) for s in held)
            if self.responder:              # mode réel : l'étape validée exécutera vraiment la commande
                waiting = waiting.replace(" simulée", "").replace(" simulé", "")
            return PENDING, (f"{text} ; " if text else "") + f"{waiting} : en attente de validation humaine"
        return AUTO_EXECUTED, text or "aucune action"

    def human_decision(self, incident: dict, decision: str, operator: str) -> tuple[str, str]:
        """Étape 3 du workflow HITL : approve, reject ou escalate."""
        if decision not in ("approve", "reject", "escalate"):
            raise ValueError(f"décision inconnue : {decision}")
        if decision == "reject":
            return REJECTED, "action annulée (faux positif), événement envoyé au buffer de réentraînement"
        if decision == "escalate":
            step = {"action": "escalate", "requires_human": True, "to": "responsable SOC"}
            return ESCALATED, f"escalade manuelle validée par {operator} : {self._run(step, incident, operator)}"
        pb = self.book.playbooks.get(incident.get("playbook") or "")
        held = [s for s in (pb["steps"] if pb else []) if s["requires_human"]]
        done = [d for d in (self._run(s, incident, operator) for s in held) if d]
        status = EXECUTED if any(s["action"] in CONTAINMENT | {"block_ip"} for s in held) else ESCALATED
        return status, f"validé par {operator} : " + (" + ".join(done) or "aucune action")

    def after_store(self, incident: dict) -> None:
        """Étapes qui ont besoin de l'incident enregistré (rapport post-incident)."""
        pb = self.book.playbooks.get(incident.get("playbook") or "")
        if pb and self.reports_dir and getattr(self.store, "db_path", ":memory:") != ":memory:" \
                and any(s["action"] == "report" and not s["requires_human"] for s in pb["steps"]):
            self.write_report(incident["incident_id"])

    def write_report(self, incident_id: str) -> Path | None:
        if not self.reports_dir:
            return None
        from .report import incident_report
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        out = self.reports_dir / f"{incident_id}.md"
        out.write_text(incident_report(self.store, incident_id), encoding="utf-8")
        return out

    # ------------------------------------------------------------ étapes
    @staticmethod
    def _account(step: dict, incident: dict) -> str | None:
        targeted = ((incident.get("key_vars") or {}).get("user") or {}).get("value")
        if step["target"] == "entity" or (step["target"] == "auto" and incident["entity_type"] == "user"):
            return incident["entity"]
        return targeted

    def _run(self, step: dict, incident: dict, operator: str | None = None) -> str:
        action, iid = step["action"], incident["incident_id"]
        if action == "alert":
            return "alerte affichée"
        if action == "block_ip":
            if incident["entity_type"] != "ip":
                return ""
            self.store.block_ip(incident["entity"], iid)
            if self.responder:
                return self.responder.block_ip(incident["entity"], iid, operator or "agent")["text"]
            return f"IP {incident['entity']} bloquée (simulation)"
        if action in CONTAINMENT:
            account = self._account(step, incident)
            if not account:
                return ""
            if action == "quarantine":
                self.store.quarantine(account, iid, operator or "agent")
            else:
                self.store.lock_account(account, iid, operator or "agent")
            if self.responder:       # mode réel : la quarantaine verrouille le compte sur la machine protégée
                prefix = "quarantaine : " if action == "quarantine" else ""
                return prefix + self.responder.lock_account(account, iid, operator or "agent")["text"]
            if action == "quarantine":
                return f"compte {account} mis en quarantaine (simulation)"
            return f"compte {account} verrouillé (simulation)"
        if action == "ticket":
            priority = step["priority"]
            if priority == "auto":
                priority = "P1" if incident["severity"] in ("Critique", "Élevé") else "P2"
            ticket = self.store.create_ticket(iid, priority, step["assignee"], _summary(incident))
            return f"ticket {ticket} ({priority}) créé pour : {step['assignee']}"
        if action == "notification":
            self.store.notify(iid, step["recipient"], _summary(incident), step["channel"])
            return f"notification envoyée à : {step['recipient']} (simulation)"
        if action == "escalate":
            ticket = self.store.create_ticket(iid, "P1", step["to"], "Escalade : " + _summary(incident))
            self.store.notify(iid, step["to"], f"[P1] Escalade : {_summary(incident)} (ticket {ticket})")
            return f"escalade vers : {step['to']}, ticket {ticket} (P1) + notification (simulation)"
        if action == "report":
            return "rapport post-incident préparé"
        raise ValueError(f"étape inconnue : {action}")


ATTACK_SUMMARY = {"brute_force": "Force brute", "privilege_abuse": "Abus de privilèges",
                  "abnormal_traffic": "Trafic anormal", "sql_injection": "Injection SQL",
                  "xss_reflected": "XSS réfléchi", "web_anomaly": "Anomalie web (ML)", "file_inclusion": "Inclusion de fichier"}


def _summary(incident: dict) -> str:
    return f"{ATTACK_SUMMARY.get(incident['attack_type'], incident['attack_type'])} : {incident['entity']} " \
           f"({incident.get('severity', '?')}, {incident.get('trigger', '?')})"
