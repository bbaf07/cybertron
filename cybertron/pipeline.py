"""Entraînement, évaluation et mesure de l'adaptation (doc. technique §3.1 et §6.2).

Indicateurs calculés sur un jeu de laboratoire étiqueté :
  * rappel (taux de détection)  : scénarios d'attaque détectés avec le bon type / scénarios d'attaque ;
  * taux de faux positifs (FPR) : événements normaux signalés à tort / événements normaux ;
  * précision des alertes        : incidents liés à une vraie attaque / incidents ouverts ;
  * temps de réponse             : de l'ingestion du journal au déclenchement du playbook.

Boucle d'adaptation (§6.2) : la journée « retours » est revue par l'analyste. Les faux positifs
confirmés rejoignent la base normale du modèle, les attaques manquées alimentent la mémoire
d'attaques (et recalibrent le seuil), puis le modèle est réentraîné.

Promotion conditionnelle (ajout G2.4) : la version candidate n'est gardée que si, sur une journée de
validation distincte, son rappel ne baisse pas et sa précision ou son F1 est au moins égal. Sinon,
l'ancien modèle reste en service ; la décision est tracée dans ``registry.json`` et dans l'audit.

La mesure avant / après est faite sur une troisième journée, jamais vue ni pour apprendre ni pour
décider, pour que le gain ne vienne pas d'un apprentissage par cœur. Deux scénarios :

* ``connues``   : attaques connues (Bryan) - feedback_day, validation_day, test_day ;
* ``nouvelles`` : mêmes attaques plus des variantes absentes de l'apprentissage (force brute très
  lente, exfiltration fractionnée) - novel_feedback_day, novel_validation_day, novel_test_day. C'est
  la mesure de P4 : « gain de détection après réentraînement avec de nouveaux exemples ».
"""

from __future__ import annotations

import copy
import json
import statistics
from collections import defaultdict
from pathlib import Path

from .agent import CyberTronAgent
from .features import ML_FEATURES, FeatureEngine, engine_from_config, vector
from .ml import AnomalyDetector
from .parser import LogEvent, read_jsonl
from .store import Store, utc_now


def _engine(cfg: dict) -> FeatureEngine:
    return engine_from_config(cfg)


def training_vectors(cfg: dict, events: list[LogEvent]) -> dict[str, list[list[float]]]:
    engine, out = _engine(cfg), {s: [] for s in ML_FEATURES}
    for e in events:
        out[e.type].append(vector(e.type, engine.compute(e)))
    return out


def train(cfg: dict, events: list[LogEvent], save: bool = True) -> AnomalyDetector:
    detector = AnomalyDetector(cfg)
    detector.fit(training_vectors(cfg, events))
    if save:
        detector.version = AnomalyDetector.next_version(cfg["paths"]["models_dir"])
        detector.save(cfg["paths"]["models_dir"])
    return detector


def _f1(precision, recall):
    if not precision or not recall:
        return None if precision is None or recall is None else 0.0
    return round(2 * precision * recall / (precision + recall), 4)


def evaluate(cfg: dict, detector: AnomalyDetector, events: list[LogEvent]) -> dict:
    """Rejoue un jeu étiqueté dans un agent isolé (base en mémoire, sans LLM) et mesure."""
    agent = CyberTronAgent(cfg, store=Store(":memory:"), detector=detector, explain=False,
                           real_responses=False)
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
        "f1": _f1(tp_incidents / total if total else None,
                  len(detected & set(scenarios)) / len(scenarios) if scenarios else None),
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
    agent = CyberTronAgent(cfg, store=Store(":memory:"), detector=detector, explain=False,
                           real_responses=False)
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


SCENARIOS = {
    "connues": {"feedback": "feedback_day.jsonl", "validation": "validation_day.jsonl", "test": "test_day.jsonl",
                "report": "adaptation_report", "label": ""},
    "nouvelles": {"feedback": "novel_feedback_day.jsonl", "validation": "novel_validation_day.jsonl",
                  "test": "novel_test_day.jsonl", "report": "adaptation_nouvelles_attaques",
                  "label": " (nouvelles attaques)"},
}


def promotion_decision(before: dict, after: dict) -> tuple[bool, str]:
    """Règle de promotion : rappel non dégradé ET (précision ou F1 au moins égal)."""
    def v(m, k):
        return m.get(k) if m.get(k) is not None else 0.0
    recall_ok = v(after, "recall") >= v(before, "recall")
    prec_ok = v(after, "precision") >= v(before, "precision")
    f1_ok = v(after, "f1") >= v(before, "f1")
    facts = (f"rappel {_pct(before.get('recall'))} -> {_pct(after.get('recall'))}, précision "
             f"{_pct(before.get('precision'))} -> {_pct(after.get('precision'))}, F1 {_pct(before.get('f1'))} -> "
             f"{_pct(after.get('f1'))} (journée de validation)")
    if not recall_ok:
        return False, "rejeté : le rappel baisse ; " + facts
    if not (prec_ok or f1_ok):
        return False, "rejeté : précision et F1 en baisse ; " + facts
    return True, "promu : " + facts


def promote_or_rollback(cfg: dict, current: AnomalyDetector, candidate: AnomalyDetector,
                        validation_events: list[LogEvent], operator: str, store: Store | None = None,
                        examples_used: int | None = None) -> dict:
    """Mesure l'ancien et le nouveau modèle sur la journée de validation et garde le meilleur."""
    models_dir = cfg["paths"]["models_dir"]
    candidate.version = AnomalyDetector.next_version(models_dir, max(current.version, candidate.version - 1))
    before = evaluate(cfg, current, validation_events)
    after = evaluate(cfg, candidate, validation_events)
    promoted, reason = promotion_decision(before, after)
    keys = ("recall", "precision", "f1", "false_positive_rate", "incidents", "false_incidents")
    decision = {"decided_at": utc_now(), "decided_by": operator, "previous_version": current.version,
                "kept_version": candidate.version if promoted else current.version,
                "validation_before": {k: before.get(k) for k in keys},
                "validation_after": {k: after.get(k) for k in keys}, "reason": reason}
    candidate.save(models_dir, promoted=promoted, decision=decision)
    if store is not None:
        used = "" if examples_used is None else f", {examples_used} exemple(s) intégré(s)"
        store.append_audit("retrain", None, operator=operator, decision="promote" if promoted else "rollback",
                           detection={"promotion": decision},
                           comment=(f"modèle v{current.version} -> v{candidate.version} promu" if promoted else
                                    f"modèle v{candidate.version} rejeté, retour au modèle v{current.version}")
                           + f"{used} ; {reason}")
    return {"promoted": promoted, "reason": reason, "candidate_version": candidate.version,
            "kept_version": decision["kept_version"], "previous_version": current.version,
            "validation_before": before, "validation_after": after}


def run_adaptation(cfg: dict, store: Store | None = None, scenario: str = "connues") -> dict:
    """Mesure avant / après réentraînement, avec promotion conditionnelle, et produit le rapport."""
    sc = SCENARIOS[scenario]
    data = Path(cfg["paths"]["data_dir"])
    detector = AnomalyDetector.load(cfg["paths"]["models_dir"])
    if detector is None:
        raise RuntimeError("Aucun modèle : lancez `python -m cybertron train` d'abord.")
    missing = [sc[k] for k in ("feedback", "validation", "test") if not (data / sc[k]).exists()]
    if missing:
        raise RuntimeError(f"Journées absentes ({', '.join(missing)}) : relancez `python -m cybertron simulate`.")
    feedback_events = read_jsonl(data / sc["feedback"])
    validation_events = read_jsonl(data / sc["validation"])
    test_events = read_jsonl(data / sc["test"])

    before = evaluate(cfg, detector, test_events)
    review = simulated_review(cfg, detector, feedback_events)

    candidate = copy.deepcopy(detector)
    for source, vectors in review["normals"].items():
        for v in vectors:
            candidate.add_feedback(source, v, is_attack=False)
    for source, vectors in review["attacks"].items():
        for v in vectors:
            candidate.add_feedback(source, v, is_attack=True)
    candidate.retrain()
    used = sum(len(v) for v in review["normals"].values()) + sum(len(v) for v in review["attacks"].values())
    promo = promote_or_rollback(cfg, detector, candidate, validation_events, "analyste-simulé", store, used)
    candidate_test = evaluate(cfg, candidate, test_events)
    after = candidate_test if promo["promoted"] else before

    def gain(key):
        return round(100 * ((after.get(key) or 0) - (before.get(key) or 0)), 1)
    report = {
        "generated_at": utc_now(), "scenario": scenario, "files": {k: sc[k] for k in ("feedback", "validation", "test")},
        "model_before": before["model_version"], "model_after": after["model_version"],
        "candidate_version": promo["candidate_version"],
        "feedback": {"false_positive_incidents": review["false_positive_incidents"],
                     "normal_examples": sum(len(v) for v in review["normals"].values()),
                     "missed_scenarios": review["missed_scenarios"],
                     "attack_examples": sum(len(v) for v in review["attacks"].values()),
                     "attack_memory": {s: getattr(m, "memory_size", 0) for s, m in candidate.models.items()}},
        "promotion": {k: promo[k] for k in ("promoted", "reason", "candidate_version", "kept_version",
                                             "previous_version", "validation_before", "validation_after")},
        "before": before, "after": after, "candidate_on_test": candidate_test,
        "precision_gain_points": gain("precision"), "recall_gain_points": gain("recall"),
        "f1_gain_points": gain("f1"),
        "false_positive_rate_change_points": round(100 * ((after["false_positive_rate"] or 0)
                                                          - (before["false_positive_rate"] or 0)), 3),
        "targets": cfg.get("sla", {}),
    }
    reports = Path(cfg["paths"]["reports_dir"])
    reports.mkdir(parents=True, exist_ok=True)
    (reports / f"{sc['report']}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (reports / f"{sc['report']}.md").write_text(adaptation_markdown(report), encoding="utf-8")

    if store is not None:
        store.add_evaluation("avant réentraînement" + sc["label"], before["model_version"], before)
        store.add_evaluation("après réentraînement" + sc["label"], after["model_version"], after)
    return report


def _pct(x):
    return "n/a" if x is None else f"{100 * x:.1f} %"


def adaptation_markdown(r: dict) -> str:
    b, a, t = r["before"], r["after"], r["targets"]
    novel = r.get("scenario") == "nouvelles"
    files = r.get("files", {"feedback": "feedback_day.jsonl", "validation": "validation_day.jsonl",
                            "test": "test_day.jsonl"})
    rows = [
        ("Rappel (scénarios détectés)", f"{_pct(b['recall'])} ({b['detected_scenarios']}/{b['attack_scenarios']})",
         f"{_pct(a['recall'])} ({a['detected_scenarios']}/{a['attack_scenarios']})", f"≥ {_pct(t.get('target_recall'))}"),
        ("Taux de faux positifs (événements)", _pct(b["false_positive_rate"]), _pct(a["false_positive_rate"]),
         f"≤ {_pct(t.get('target_false_positive_rate'))}"),
        ("Précision des alertes", _pct(b["precision"]), _pct(a["precision"]), ""),
        ("F1 (précision × rappel)", _pct(b.get("f1")), _pct(a.get("f1")), ""),
        ("Incidents ouverts", b["incidents"], a["incidents"], ""),
        ("dont faux positifs", b["false_incidents"], a["false_incidents"], ""),
        ("Temps de réponse moyen", f"{b['latency_ms_mean']} ms", f"{a['latency_ms_mean']} ms",
         f"< {t.get('response_time_seconds')} s"),
        ("Temps de réponse max", f"{b['latency_ms_max']} ms", f"{a['latency_ms_max']} ms", ""),
    ]
    p = r.get("promotion", {})
    title = "nouvelles attaques jamais vues" if novel else "attaques connues"
    lines = [
        f"# CyberTron - Rapport de mesures avant / après réentraînement ({title})", "",
        f"Généré le {r['generated_at']} - modèle v{r['model_before']} -> v{r['model_after']}.", "",
        f"Mesures faites sur `{files['test']}`, jamais utilisée pour l'apprentissage, les retours ni la "
        f"décision de promotion. Retours : `{files['feedback']}`. Promotion décidée sur `{files['validation']}`.", "",
        "| Indicateur | Avant | Après | Cible |", "|---|---|---|---|",
        *[f"| {n} | {x} | {y} | {z} |" for n, x, y, z in rows], "",
        f"**Gain de détection (rappel) : {r.get('recall_gain_points', 0):+} points. "
        f"Gain de précision : {r['precision_gain_points']:+} points. Gain de F1 : {r.get('f1_gain_points', 0):+} points.** "
        f"Cible P4 : +{t.get('target_adaptation_gain_points')} points de détection.", "",
        "## Promotion conditionnelle", "",
        f"- Version candidate : v{p.get('candidate_version')} ; version gardée : v{p.get('kept_version')}",
        f"- Décision : {p.get('reason')}", "",
        "## Retours de l'analyste intégrés", "",
        f"- Incidents faux positifs confirmés : {r['feedback']['false_positive_incidents']} "
        f"({r['feedback']['normal_examples']} exemples normaux ajoutés à la base d'apprentissage)",
        f"- Scénarios d'attaque manqués : {len(r['feedback']['missed_scenarios'])} "
        f"({r['feedback']['attack_examples']} exemples ; mémoire d'attaques retenue : "
        f"{sum((r['feedback'].get('attack_memory') or {}).values())} exemple(s) distinct(s))", "",
        "## Rappel par type d'attaque", "",
        "| Type | Avant | Après |", "|---|---|---|",
        *[f"| {k} | {_pct(v)} | {_pct(a['recall_by_type'].get(k))} |" for k, v in b["recall_by_type"].items()],
        "",
    ]
    return "\n".join(lines)


def train_from_real(cfg: dict, real_events: list[LogEvent], operator: str = "cli", store: Store | None = None,
                    include_simulated: bool = True, validation_events: list[LogEvent] | None = None) -> dict:
    """Entraîne une version candidate sur les journaux réels normaux collectés par le connecteur.

    Par défaut, la base normale simulée (``train_normal.jsonl``) est gardée et complétée par les
    journaux réels : le modèle apprend le normal des vraies machines sans oublier le reste. Sans modèle
    en service, la candidate est mise en service directement. Sinon, elle passe par la promotion
    conditionnelle sur la journée de validation (rappel non dégradé, précision ou F1 au moins égal)."""
    if not real_events:
        raise RuntimeError("Aucun journal réel normal : lancez d'abord `python -m cybertron ecouter --collecter`.")
    data = Path(cfg["paths"]["data_dir"])
    events = list(real_events)
    base = data / "train_normal.jsonl"
    simulated = 0
    if include_simulated and base.exists():
        sim = read_jsonl(base)
        simulated = len(sim)
        events = sim + events
    events.sort(key=lambda e: e.ts)
    by_source = {s: sum(1 for e in real_events if e.type == s) for s in ML_FEATURES}
    candidate = train(cfg, events, save=False)
    missing = [s for s in ML_FEATURES if s not in candidate.models]
    current = AnomalyDetector.load(cfg["paths"]["models_dir"])
    summary = {"real_events": len(real_events), "real_by_source": by_source, "simulated_events": simulated,
               "sources_without_model": missing}
    if current is None:
        candidate.version = AnomalyDetector.next_version(cfg["paths"]["models_dir"])
        candidate.save(cfg["paths"]["models_dir"])
        if store is not None:
            store.append_audit("retrain", None, operator=operator, decision="promote",
                               detection={"real_training": summary},
                               comment=f"modèle v{candidate.version} entraîné sur {len(real_events)} journaux réels "
                                       f"normaux (+ {simulated} simulés), premier modèle : mis en service")
        return {**summary, "promoted": True, "kept_version": candidate.version,
                "candidate_version": candidate.version, "reason": "premier modèle : mis en service"}
    if validation_events is None:
        path = data / "validation_day.jsonl"
        if not path.exists():
            raise RuntimeError("Journée de validation absente (promotion conditionnelle impossible) : "
                               "lancez `python -m cybertron simulate`.")
        validation_events = read_jsonl(path)
    candidate.version = max(candidate.version, current.version + 1)
    result = promote_or_rollback(cfg, current, candidate, validation_events, operator, store, len(real_events))
    return {**summary, **{k: result[k] for k in ("promoted", "kept_version", "candidate_version", "reason")}}
