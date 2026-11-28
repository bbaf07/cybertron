"""Exports et rapport post-incident (doc. technique §7.4)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime

from .features import FEATURE_LABELS
from .playbooks import PENDING
from .store import Store

ATTACK_FR = {"brute_force": "Force brute", "privilege_abuse": "Abus de privilèges",
             "abnormal_traffic": "Trafic anormal", "sql_injection": "Injection SQL", "xss_reflected": "XSS réfléchi",
             "web_anomaly": "Anomalie web (ML)"}


def export_audit(records: list[dict], fmt: str) -> str:
    """Journal d'audit filtré en JSON (intégration SIEM) ou CSV (analyse décisionnelle)."""
    if fmt == "json":
        return json.dumps(records, indent=2, ensure_ascii=False, default=str)
    buf = io.StringIO()
    if records:
        writer = csv.DictWriter(buf, fieldnames=list(records[0]), extrasaction="ignore")
        writer.writeheader()
        for r in records:
            writer.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v
                             for k, v in r.items()})
    return buf.getvalue()


def incident_report(store: Store, incident_id: str) -> str:
    """Fiche résumé Markdown : chronologie, explication de l'agent, preuve de validation humaine."""
    inc = store.get_incident(incident_id)
    if inc is None:
        raise KeyError(incident_id)
    audit = store.audit_records(incident_id=incident_id)
    lines = [
        f"# Rapport post-incident {inc['incident_id']}", "",
        "| Champ | Valeur |", "|---|---|",
        f"| Type d'attaque | {ATTACK_FR.get(inc['attack_type'], inc['attack_type'])} |",
        f"| Entité | {inc['entity']} ({inc['entity_type']}) |",
        f"| Sévérité | {inc['severity']} |",
        f"| Confiance | {inc['confidence']:.2f} |",
        f"| Détecteur | {inc['detector']} ({inc['trigger']}) |",
        f"| Playbook | {inc['playbook']} |",
        f"| Décision | {inc.get('decision_mode') or '?'} : {inc.get('decision_reason') or '?'} |",
        f"| Statut | {inc['status']} |",
        f"| Événements regroupés | {inc['event_count']} |",
        f"| Temps de réponse | {inc['latency_ms']} ms |", "",
        "## Chronologie", "",
        "Horodatages des journaux (temps de l'événement) :", "",
        f"- {inc['first_event_ts']} : premier événement suspect",
        f"- {inc['last_event_ts']} : dernier événement rattaché ({inc['event_count']} événements regroupés)", "",
        "Horodatages de traitement (horloge CyberTron) :", "",
    ]
    initial = next((r["action_taken"] for r in audit if r["record_type"] == "detection"), inc["action_taken"])
    lines.append(f"- {inc['detected_at']} : détection et déclenchement du playbook ({initial})")
    for rec in audit:
        if rec["record_type"] in ("detection_update", "playbook_update"):
            lines.append(f"- {rec['timestamp']} : {rec['comment']}")
        if rec["record_type"] == "human_decision":
            lines.append(f"- {rec['timestamp']} : décision humaine « {rec['decision']} » par "
                         f"{rec['human_operator_id']} ({rec['comment']})")
        elif rec["record_type"] == "feedback":
            lines.append(f"- {rec['timestamp']} : retour analyste « {rec['decision']} » par {rec['human_operator_id']}")
    lines += ["", "## Variables clés", "", "| Variable | Valeur | Valeur normale |", "|---|---|---|"]
    for name, v in (inc["key_vars"] or {}).items():
        lines.append(f"| {FEATURE_LABELS.get(name, name)} | {v.get('value')} | {v.get('normal') if v.get('normal') is not None else '-'} |")
    lines += ["", "## Explication de l'agent", "", f"> {inc['explanation']}", "",
              f"Mode : {inc['explanation_mode']}.", "", "## Validation humaine", ""]
    if inc["decided_by"]:
        lines += [f"- Analyste : {inc['decided_by']}", f"- Décision : {inc['decision']}",
                  f"- Horodatage : {inc['decided_at']}", f"- Justification : {inc['decision_comment']}"]
    elif inc["status"] == PENDING:
        lines.append("- En attente de validation par un analyste.")
    else:
        lines.append("- Playbook exécuté automatiquement (alerte et blocage simulé de l'IP), sans validation requise.")
    lines += ["", "## Preuves (journal d'audit scellé SHA-256)", "", "| Horodatage | Type | Hash |", "|---|---|---|"]
    for rec in audit:
        lines.append(f"| {rec['timestamp']} | {rec['record_type']} | `{rec['hash'][:16]}…` |")
    lines += ["", f"_Rapport généré le {datetime.now().isoformat(timespec='seconds')} - CyberTron, laboratoire uniquement._"]
    return "\n".join(lines)
