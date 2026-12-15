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
             "web_anomaly": "Anomalie web (ML)", "file_inclusion": "Inclusion de fichier (LFI)"}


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


def summary_report(store: Store, limit: int = 40) -> str:
    """Rapport de synthèse Markdown : indicateurs, répartition, incidents principaux, décisions et mesures du modèle.

    C'est le rapport « global » exporté en PDF depuis la page Rapports (le rapport post-incident, lui,
    décrit un seul incident).
    """
    incidents = store.list_incidents()
    sev_rank = {"Critique": 0, "Élevé": 1, "Moyen": 2, "Faible": 3}
    by_sev, by_type, by_status = {}, {}, {}
    for i in incidents:
        by_sev[i["severity"]] = by_sev.get(i["severity"], 0) + 1
        by_type[i["attack_type"]] = by_type.get(i["attack_type"], 0) + 1
        by_status[i["status"]] = by_status.get(i["status"], 0) + 1
    pending = by_status.get(PENDING, 0)
    lines = [
        "# Rapport de synthèse CyberTron", "",
        f"Généré le {datetime.now().isoformat(timespec='seconds')}. Laboratoire uniquement : actions simulées "
        "sauf mode réel explicitement activé.", "",
        "## Indicateurs", "", "| Indicateur | Valeur |", "|---|---|",
        f"| Incidents ouverts | {len(incidents)} |",
        f"| En attente de validation humaine | {pending} |",
        f"| Incidents critiques | {by_sev.get('Critique', 0)} |",
        f"| Décisions humaines enregistrées | {sum(1 for i in incidents if i['decided_by'])} |",
        f"| Comptes en quarantaine | {len(store.quarantined_accounts())} |",
        f"| IP bloquées | {len(store.blocked_ips())} |", "",
        "## Répartition", "", "| Gravité | Incidents |", "|---|---|",
    ]
    lines += [f"| {s} | {by_sev[s]} |" for s in sorted(by_sev, key=lambda s: sev_rank.get(s, 9))]
    lines += ["", "| Type d'attaque | Incidents |", "|---|---|"]
    lines += [f"| {ATTACK_FR.get(t, t)} | {n} |" for t, n in sorted(by_type.items(), key=lambda kv: -kv[1])]
    lines += ["", f"## Principaux incidents (les {min(limit, len(incidents))} plus graves)", ""]
    if incidents:
        top = sorted(incidents, key=lambda i: (i["status"] != PENDING, sev_rank.get(i["severity"], 9),
                                               -(i["event_count"] or 0)))[:limit]
        lines += ["| Incident | Attaque | Entité | Gravité | Statut | Événements |", "|---|---|---|---|---|---|"]
        lines += [f"| {i['incident_id']} | {ATTACK_FR.get(i['attack_type'], i['attack_type'])} | {i['entity']} | "
                  f"{i['severity']} | {i['status']} | {i['event_count']} |" for i in top]
    else:
        lines.append("Aucun incident pour l'instant.")
    decided = [i for i in incidents if i["decided_by"]]
    lines += ["", "## Décisions humaines", ""]
    if decided:
        lines += ["| Incident | Décision | Analyste | Justification |", "|---|---|---|---|"]
        lines += [f"| {i['incident_id']} | {i['decision']} | {i['decided_by']} | "
                  f"{(i['decision_comment'] or '').replace('|', '/')} |" for i in decided[:limit]]
    else:
        lines.append("Aucune décision humaine pour l'instant.")
    evals = store.evaluations()
    if evals:
        lines += ["", "## Mesures du modèle", "", "| Mesure | Modèle | Rappel | Faux positifs | Précision |", "|---|---|---|---|---|"]

        def p(x):
            return "n/a" if x is None else f"{100 * x:.1f} %"
        lines += [f"| {e['name']} | v{e['model_version']} | {p(e['metrics'].get('recall'))} | "
                  f"{p(e['metrics'].get('false_positive_rate'))} | {p(e['metrics'].get('precision'))} |"
                  for e in evals[-8:]]
    verify = store.verify_audit()
    lines += ["", "## Journal d'audit", "",
              f"{verify['records']} entrées, chaîne SHA-256 {'intègre' if verify['ok'] else 'ALTÉRÉE'}."]
    return "\n".join(lines)
