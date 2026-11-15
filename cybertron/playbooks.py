"""Playbooks SOAR et table de décision (doc. technique §6.1 et §7.2).

L'agent choisit le playbook dans une table fixe « type d'attaque -> réponse » : ni le ML ni le
LLM ne peuvent inventer une réponse. Toutes les actions sont simulées (laboratoire) : le blocage
d'IP, la quarantaine, les tickets et les notifications sont seulement inscrits dans la base CyberTron.

Supervision humaine : toute réponse qui engage un tiers ou isole une ressource (quarantaine d'un
compte, escalade d'un trafic anormal) passe en ``PENDING_HUMAN_VALIDATION``. Seule l'alerte, sans
effet sur le système, est émise tout de suite pour que l'analyste voie l'incident immédiatement.
"""

from __future__ import annotations

from .store import Store

PLAYBOOKS = {
    "brute_force": {
        "id": "PB-ALERT-BLOCK", "name": "Alerte & blocage IP",
        "action": "alerte dans le tableau de bord et blocage simulé de l'IP source",
        "requires_human": False,
    },
    "privilege_abuse": {
        "id": "PB-QUARANTINE", "name": "Quarantaine du compte",
        "action": "isolation simulée du compte, soumise à validation humaine",
        "requires_human": True,
        "pending_action": "en attente de validation humaine (quarantaine verrouillée)",
    },
    "abnormal_traffic": {
        "id": "PB-ESCALATE", "name": "Escalade analyste",
        "action": "alerte immédiate, puis ticket prioritaire et notification de l'analyste SOC après validation humaine",
        "requires_human": True,
        "pending_action": "alerte affichée ; escalade (ticket + notification) en attente de validation humaine",
    },
}

# Décisions humaines possibles et leur libellé, par playbook (tableau de bord et rapports)
DECISIONS = {
    "PB-QUARANTINE": {"approve": "Mettre en quarantaine", "reject": "Rejeter, faux positif",
                      "escalate": "Escalader au responsable SOC"},
    "PB-ESCALATE": {"approve": "Valider l'escalade (ticket + notification de l'analyste SOC)",
                    "reject": "Rejeter, faux positif", "escalate": "Escalader directement au responsable SOC"},
}

# Statuts du cycle de vie d'un incident
AUTO_EXECUTED = "AUTO_EXECUTED"
PENDING = "PENDING_HUMAN_VALIDATION"
EXECUTED = "EXECUTED"
REJECTED = "REJECTED"
ESCALATED = "ESCALATED"

SEVERITIES = ["Critique", "Élevé", "Moyen", "Faible"]


def select_playbook(attack_type: str) -> dict:
    """Table de décision : un type d'attaque -> un playbook prédéfini."""
    return PLAYBOOKS[attack_type]


def severity(attack_type: str, trigger: str, confidence: float) -> str:
    if attack_type == "brute_force":
        if trigger == "R-BF-02":
            return "Critique"      # un succès après la rafale : compte peut-être compromis
        if trigger == "R-BF-01":
            return "Élevé"
        return "Élevé" if confidence >= 0.85 else "Moyen"
    if attack_type == "privilege_abuse":
        return "Critique" if confidence >= 0.8 else "Élevé"
    if confidence >= 0.8:
        return "Élevé"
    return "Moyen" if confidence >= 0.65 else "Faible"


class PlaybookRunner:
    def __init__(self, store: Store):
        self.store = store

    def trigger(self, incident: dict) -> tuple[str, str]:
        """Déclenche le playbook ; retourne (statut, action réellement exécutée)."""
        pb = select_playbook(incident["attack_type"])
        if pb["requires_human"]:
            return PENDING, pb["pending_action"]
        if incident["entity_type"] == "ip":
            self.store.block_ip(incident["entity"], incident["incident_id"])
            return AUTO_EXECUTED, f"alerte affichée + IP {incident['entity']} bloquée (simulation)"
        return AUTO_EXECUTED, "alerte affichée"

    def human_decision(self, incident: dict, decision: str, operator: str) -> tuple[str, str]:
        """Étape 3 du workflow HITL : approve, reject ou escalate (selon le playbook de l'incident)."""
        playbook = incident.get("playbook") or select_playbook(incident["attack_type"])["id"]
        if decision not in DECISIONS.get(playbook, {}):
            raise ValueError(f"décision inconnue : {decision}")
        if decision == "reject":
            return REJECTED, "action annulée (faux positif), événement envoyé au buffer de réentraînement"
        if decision == "escalate":
            return ESCALATED, self._escalate(incident, "P1", "responsable SOC",
                                             f"Escalade manuelle : {incident['attack_type']} sur {incident['entity']}",
                                             f"escalade manuelle vers le responsable SOC, validée par {operator}")
        if playbook == "PB-ESCALATE":
            priority = "P1" if incident["severity"] in ("Critique", "Élevé") else "P2"
            return ESCALATED, self._escalate(incident, priority, "analyste SOC",
                                             f"Trafic anormal depuis {incident['entity']}",
                                             f"escalade validée par {operator}")
        self.store.quarantine(incident["entity"], incident["incident_id"], operator)
        return EXECUTED, f"compte {incident['entity']} mis en quarantaine (simulation)"

    def _escalate(self, incident: dict, priority: str, assignee: str, summary: str, prefix: str) -> str:
        """Ticket + notification simulés ; retourne l'action exécutée, pour le journal d'audit."""
        ticket = self.store.create_ticket(incident["incident_id"], priority, assignee, summary)
        self.store.notify(incident["incident_id"], assignee, f"[{priority}] {summary} (ticket {ticket})")
        return f"{prefix} : ticket {ticket} ({priority}) créé + {assignee} notifié (simulation)"
