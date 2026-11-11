"""Playbooks SOAR et table de décision (doc. technique §6.1 et §7.2).

L'agent choisit le playbook dans une table fixe « type d'attaque -> réponse » : ni le ML ni le
LLM ne peuvent inventer une réponse. Toutes les actions sont simulées (laboratoire) : le blocage
d'IP, la quarantaine et les tickets sont seulement inscrits dans la base CyberTron.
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
    },
    "abnormal_traffic": {
        "id": "PB-ESCALATE", "name": "Escalade analyste",
        "action": "ticket prioritaire et notification de l'analyste SOC",
        "requires_human": False,
    },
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
            return PENDING, "en attente de validation humaine (quarantaine verrouillée)"
        if pb["id"] == "PB-ALERT-BLOCK":
            if incident["entity_type"] == "ip":
                self.store.block_ip(incident["entity"], incident["incident_id"])
                return AUTO_EXECUTED, f"alerte affichée + IP {incident['entity']} bloquée (simulation)"
            return AUTO_EXECUTED, "alerte affichée"
        priority = "P1" if incident["severity"] in ("Critique", "Élevé") else "P2"
        ticket = self.store.create_ticket(incident["incident_id"], priority, "analyste SOC",
                                          f"Trafic anormal depuis {incident['entity']}")
        return AUTO_EXECUTED, f"ticket {ticket} ({priority}) créé + notification de l'analyste SOC"

    def human_decision(self, incident: dict, decision: str, operator: str) -> tuple[str, str]:
        """Étape 3 du workflow HITL : approve, reject ou escalate."""
        if decision == "approve":
            self.store.quarantine(incident["entity"], incident["incident_id"], operator)
            return EXECUTED, f"compte {incident['entity']} mis en quarantaine (simulation)"
        if decision == "reject":
            return REJECTED, "action annulée (faux positif), événement envoyé au buffer de réentraînement"
        if decision == "escalate":
            ticket = self.store.create_ticket(incident["incident_id"], "P1", "responsable SOC",
                                              f"Escalade manuelle : {incident['attack_type']} sur {incident['entity']}")
            return ESCALATED, f"escalade manuelle vers le responsable SOC (ticket {ticket})"
        raise ValueError(f"décision inconnue : {decision}")
