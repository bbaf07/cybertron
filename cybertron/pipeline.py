"""Entraînement, évaluation et mesure de l'adaptation (doc. technique §3.1 et §6.2).

Indicateurs calculés sur un jeu de laboratoire étiqueté :
  * rappel (taux de détection)  : scénarios d'attaque détectés avec le bon type / scénarios d'attaque ;
  * taux de faux positifs (FPR) : événements normaux signalés à tort / événements normaux ;
  * précision des alertes        : incidents liés à une vraie attaque / incidents ouverts ;
  * temps de réponse             : de l'ingestion du journal au déclenchement du playbook.

Boucle d'adaptation (§6.2) : la journée « retours » est revue par l'analyste. Les faux positifs
confirmés rejoignent la base normale du modèle, les attaques manquées recalibrent le seuil, puis
le modèle est réentraîné. La mesure avant / après est faite sur une autre journée, jamais vue,
pour que le gain ne vienne pas d'un apprentissage par cœur.
"""

from __future__ import annotations

import copy
import json
import statistics
from collections import defaultdict
from pathlib import Path

from .agent import CyberTronAgent
from .features import ML_FEATURES, FeatureEngine, vector
from .ml import AnomalyDetector
from .parser import LogEvent, read_jsonl
from .store import Store, utc_now


def _engine(cfg: dict) -> FeatureEngine:
    bh = cfg.get("business_hours", {})
    return FeatureEngine(bh.get("start", 7), bh.get("end", 19))


def training_vectors(cfg: dict, events: list[LogEvent]) -> dict[str, list[list[float]]]:
    engine, out = _engine(cfg), {s: [] for s in ML_FEATURES}
    for e in events:
        out[e.type].append(vector(e.type, engine.compute(e)))
    return out


def train(cfg: dict, events: list[LogEvent], save: bool = True) -> AnomalyDetector:
    detector = AnomalyDetector(cfg)
    detector.fit(training_vectors(cfg, events))
    if save:
        detector.save(cfg["paths"]["models_dir"])
    return detector


def evaluate(cfg: dict, detector: AnomalyDetector, events: list[LogEvent]) -> dict:
    """Rejoue un jeu étiqueté dans un agent isolé (base en mémoire, sans LLM) et mesure."""
    agent = CyberTronAgent(cfg, store=Store(":memory:"), detector=detector, explain=False)
    agent.process_stream(events)
    incidents = agent.store.list_incidents()

    scenarios = {e.truth["scenario_id"]: e.truth["label"] for e in events
                 if e.truth.get("label", "normal") != "normal"}
    detected = set()
    tp_incidents = 0
    for inc in incidents:
        truth = [t.split("|", 1) for t in (inc["ground_truth"] or [])]
        if any(label != "normal" for label, _ in truth):
            tp_incidents += 1
        for label, sid in truth:
            if label == inc["attack_type"]:
                detected.add(sid)

    per_type = defaultdict(lambda: [0, 0])
    for sid, label in scenarios.items():
        per_type[label][1] += 1
        per_type[label][0] += int(sid in detected)

    c = agent.counters
    lat = sorted(agent.latencies_ms)
    total = len(incidents)
    return {
        "events": c["events"],
        "attack_scenarios": len(scenarios),
        "detected_scenarios": len(detected & set(scenarios)),
        "recall": round(len(detected & set(scenarios)) / len(scenarios), 4) if scenarios else None,
        "recall_by_type": {k: round(v[0] / v[1], 4) for k, v in sorted(per_type.items())},
        "false_positive_rate": round(c["normal_flagged"] / c["normal_events"], 5) if c["normal_events"] else None,
        "incidents": total,
        "true_incidents": tp_incidents,
        "false_incidents": total - tp_incidents,
        "precision": round(tp_incidents / total, 4) if total else None,
        "latency_ms_mean": round(statistics.mean(lat), 2) if lat else None,
        "latency_ms_p95": round(lat[int(0.95 * (len(lat) - 1))], 2) if lat else None,
        "latency_ms_max": round(lat[-1], 2) if lat else None,
        "incidents_by_detector": {d: sum(1 for i in incidents if i["detector"] == d)
                                  for d in sorted({i["detector"] for i in incidents})},
        "model_version": detector.version,
    }


NEW_RULES = ["R-PA-01", "R-PA-02", "R-PA-03", "R-TR-01", "R-TR-02"]


def with_rules(cfg: dict, enabled: bool, rules: list[str] = NEW_RULES) -> dict:
    """Copie de la configuration avec les règles indiquées activées ou désactivées."""
    out = copy.deepcopy(cfg)
    for rule in rules:
        out.setdefault("signatures", {}).setdefault(rule, {})["enabled"] = enabled
    return out


def compare_signatures(cfg: dict, detector: AnomalyDetector, events: list[LogEvent]) -> dict:
    """Apport des signatures R-PA et R-TR à côté du One-Class SVM, sur un même jeu étiqueté.

    * ``ml_r_bf``     : version initiale (One-Class SVM + R-BF-01/02) ;
    * ``ml_toutes``   : One-Class SVM + toutes les signatures ;
    * ``signatures``  : signatures seules (sans ML), pour voir ce qu'elles reconnaissent d'elles-mêmes.
    """
    no_ml = AnomalyDetector(cfg)          # modèle vide : seules les signatures détectent
    return {
        "ml_r_bf": evaluate(with_rules(cfg, False), detector, events),
        "ml_toutes": evaluate(with_rules(cfg, True), detector, events),
        "signatures": evaluate(with_rules(cfg, True), no_ml, events),
    }


def simulated_review(cfg: dict, detector: AnomalyDetector, events: list[LogEvent]) -> dict:
    """Revue de la journée « retours » par un analyste simulé (il connaît la vérité terrain du labo).

    Dans le tableau de bord, ces retours sont saisis par un vrai analyste ; ici on les simule pour
    obtenir une mesure reproductible.
    """
    agent = CyberTronAgent(cfg, store=Store(":memory:"), detector=detector, explain=False)
    agent.process_stream(events)
    normals, attacks = defaultdict(list), defaultdict(list)
    fp_incidents, detected = 0, set()
    for inc in agent.store.list_incidents():
        truth = [t.split("|", 1) for t in (inc["ground_truth"] or [])]
        if all(label == "normal" for label, _ in truth):
            fp_incidents += 1
            normals[inc["ml_source"]].extend(inc["feature_vector"] or [])
        detected.update(sid for label, sid in truth if label == inc["attack_type"])

    # Faux négatifs : scénarios d'attaque manqués -> exemples d'attaque pour recalibrer le seuil
    engine = _engine(cfg)
    missed = set()
    for e in events:
        f = engine.compute(e)
        sid = e.truth.get("scenario_id")
        if e.truth.get("label", "normal") != "normal" and sid not in detected:
            attacks[e.type].append(vector(e.type, f))
            missed.add(sid)
    return {"normals": dict(normals), "attacks": dict(attacks),
            "false_positive_incidents": fp_incidents, "missed_scenarios": sorted(missed)}


def run_adaptation(cfg: dict, store: Store | None = None) -> dict:
    """Mesure avant / après réentraînement et produit le rapport de mesures."""
    data = Path(cfg["paths"]["data_dir"])
    detector = AnomalyDetector.load(cfg["paths"]["models_dir"])
    if detector is None:
        raise RuntimeError("Aucun modèle : lancez `python -m cybertron train` d'abord.")
    feedback_events = read_jsonl(data / "feedback_day.jsonl")
    test_events = read_jsonl(data / "test_day.jsonl")

    before = evaluate(cfg, detector, test_events)
    review = simulated_review(cfg, detector, feedback_events)

    adapted = copy.deepcopy(detector)
    for source, vectors in review["normals"].items():
        for v in vectors:
            adapted.add_feedback(source, v, is_attack=False)
    for source, vectors in review["attacks"].items():
        for v in vectors:
            adapted.add_feedback(source, v, is_attack=True)
    adapted.retrain()
    after = evaluate(cfg, adapted, test_events)
    adapted.save(cfg["paths"]["models_dir"])

    gain = round(100 * ((after["precision"] or 0) - (before["precision"] or 0)), 1)
    report = {
        "generated_at": utc_now(),
        "model_before": before["model_version"], "model_after": after["model_version"],
        "feedback": {"false_positive_incidents": review["false_positive_incidents"],
                     "normal_examples": sum(len(v) for v in review["normals"].values()),
                     "missed_scenarios": review["missed_scenarios"],
                     "attack_examples": sum(len(v) for v in review["attacks"].values())},
        "before": before, "after": after, "precision_gain_points": gain,
        "targets": cfg.get("sla", {}),
    }
    reports = Path(cfg["paths"]["reports_dir"])
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "adaptation_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False),
                                                    encoding="utf-8")
    (reports / "adaptation_report.md").write_text(adaptation_markdown(report), encoding="utf-8")

    if store is not None:
        store.add_evaluation("avant réentraînement", before["model_version"], before)
        store.add_evaluation("après réentraînement", after["model_version"], after)
        store.append_audit("retrain", None, operator="analyste-simulé", decision="retrain",
                           comment=f"modèle v{before['model_version']} -> v{after['model_version']}, "
                                   f"précision {before['precision']} -> {after['precision']} ({gain:+} pts)")
    return report


def _pct(x):
    return "n/a" if x is None else f"{100 * x:.1f} %"


def adaptation_markdown(r: dict) -> str:
    b, a, t = r["before"], r["after"], r["targets"]
    rows = [
        ("Rappel (scénarios détectés)", _pct(b["recall"]), _pct(a["recall"]), f"≥ {_pct(t.get('target_recall'))}"),
        ("Taux de faux positifs (événements)", _pct(b["false_positive_rate"]), _pct(a["false_positive_rate"]),
         f"≤ {_pct(t.get('target_false_positive_rate'))}"),
        ("Précision des alertes", _pct(b["precision"]), _pct(a["precision"]),
         f"+{t.get('target_adaptation_gain_points')} points"),
        ("Incidents ouverts", b["incidents"], a["incidents"], ""),
        ("dont faux positifs", b["false_incidents"], a["false_incidents"], ""),
        ("Temps de réponse moyen", f"{b['latency_ms_mean']} ms", f"{a['latency_ms_mean']} ms",
         f"< {t.get('response_time_seconds')} s"),
        ("Temps de réponse max", f"{b['latency_ms_max']} ms", f"{a['latency_ms_max']} ms", ""),
    ]
    lines = [
        "# CyberTron - Rapport de mesures avant / après réentraînement", "",
        f"Généré le {r['generated_at']} - modèle v{r['model_before']} -> v{r['model_after']}.", "",
        "Mesures faites sur la journée de test (`test_day.jsonl`), jamais utilisée pour l'apprentissage ni "
        "pour les retours. Les retours viennent de la journée `feedback_day.jsonl`.", "",
        "| Indicateur | Avant | Après | Cible |", "|---|---|---|---|",
        *[f"| {n} | {x} | {y} | {z} |" for n, x, y, z in rows], "",
        f"**Gain de précision : {r['precision_gain_points']:+} points.**", "",
        "## Retours de l'analyste intégrés", "",
        f"- Incidents faux positifs confirmés : {r['feedback']['false_positive_incidents']} "
        f"({r['feedback']['normal_examples']} exemples normaux ajoutés à la base d'apprentissage)",
        f"- Scénarios d'attaque manqués : {len(r['feedback']['missed_scenarios'])} "
        f"({r['feedback']['attack_examples']} exemples utilisés pour recalibrer le seuil)", "",
        "## Rappel par type d'attaque", "",
        "| Type | Avant | Après |", "|---|---|---|",
        *[f"| {k} | {_pct(v)} | {_pct(a['recall_by_type'].get(k))} |" for k, v in b["recall_by_type"].items()],
        "",
    ]
    return "\n".join(lines)
