"""Interface en ligne de commande : ``python -m cybertron <commande>``.

Commandes :
  simulate      génère les journaux simulés du laboratoire (data/*.jsonl)
  train         entraîne les modèles d'anomalies sur la base normale
  evaluate      mesure rappel, faux positifs, précision et temps de réponse
  adapt         boucle d'adaptation : retours analyste, réentraînement, mesures avant / après
  run           rejoue un flux dans l'agent (base persistante, utilisée par le tableau de bord)
  verify-audit  vérifie l'intégrité du journal d'audit (chaîne SHA-256)
  report        génère le rapport post-incident Markdown d'un incident
  reset         efface la base, le journal d'audit, les modèles et les rapports
  demo          enchaîne simulate, train, evaluate et adapt
"""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import sys
from pathlib import Path

from .agent import CyberTronAgent
from .config import load_config
from .ml import AnomalyDetector
from .parser import ParseStats, read_jsonl
from .pipeline import evaluate, run_adaptation, train
from .report import incident_report
from .simulator import generate_datasets
from .store import Store


def _pct(x):
    return "n/a" if x is None else f"{100 * x:.1f} %"


def _print_metrics(title: str, m: dict) -> None:
    print(f"\n== {title} (modèle v{m['model_version']}) ==")
    print(f"  Scénarios d'attaque détectés : {m['detected_scenarios']}/{m['attack_scenarios']}  "
          f"-> rappel {_pct(m['recall'])}")
    for k, v in m["recall_by_type"].items():
        print(f"     - {k:<17} {_pct(v)}")
    print(f"  Taux de faux positifs (événements normaux signalés) : {_pct(m['false_positive_rate'])}")
    print(f"  Incidents : {m['incidents']} dont {m['false_incidents']} faux positifs "
          f"-> précision {_pct(m['precision'])}")
    print(f"  Temps de réponse : moyen {m['latency_ms_mean']} ms, p95 {m['latency_ms_p95']} ms, "
          f"max {m['latency_ms_max']} ms")


def cmd_simulate(cfg, args) -> int:
    counts = generate_datasets(cfg["paths"]["data_dir"], attacks_per_type=args.attacks)
    for name, n in counts.items():
        print(f"  {name:<22} {n:>7} événements")
    return 0


def cmd_train(cfg, args) -> int:
    stats = ParseStats()
    events = read_jsonl(Path(cfg["paths"]["data_dir"]) / "train_normal.jsonl", stats)
    detector = train(cfg, events)
    print(f"Modèle v{detector.version} entraîné sur {stats.accepted} événements normals "
          f"({stats.rejected} lignes rejetées).")
    for source, model in detector.models.items():
        print(f"  {source:<10} {model.n_samples:>6} échantillons, seuil {model.threshold:.4f}")
    return 0


def cmd_evaluate(cfg, args) -> int:
    detector = AnomalyDetector.load(cfg["paths"]["models_dir"])
    if detector is None:
        print("Aucun modèle : lancez d'abord `python -m cybertron train`.")
        return 1
    events = read_jsonl(Path(cfg["paths"]["data_dir"]) / args.dataset)
    m = evaluate(cfg, detector, events)
    _print_metrics(f"Évaluation sur {args.dataset}", m)
    Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"]).add_evaluation(args.dataset, m["model_version"], m)
    return 0


def cmd_adapt(cfg, args) -> int:
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    report = run_adaptation(cfg, store)
    _print_metrics("Avant réentraînement", report["before"])
    _print_metrics("Après réentraînement", report["after"])
    print(f"\nGain de précision : {report['precision_gain_points']:+} points "
          f"(cible : +{cfg['sla']['target_adaptation_gain_points']}).")
    print(f"Rapport : {Path(cfg['paths']['reports_dir']) / 'adaptation_report.md'}")
    return 0


def cmd_run(cfg, args) -> int:
    agent = CyberTronAgent(cfg, explain=not args.no_llm)
    if agent.detector is None:
        print("Attention : aucun modèle ML, seules les signatures sont actives.")
    path = Path(cfg["paths"]["data_dir"]) / args.dataset
    with open(path, encoding="utf-8") as fh:
        created = agent.ingest_lines(fh)
    s = agent.stats()
    print(f"{s['parsed']} événements traités ({s['rejected_lines']} lignes rejetées), "
          f"{len(created)} incidents ouverts, temps de réponse moyen {s['latency_ms_mean']} ms.")
    pending = [i for i in created if i["status"] == "PENDING_HUMAN_VALIDATION"]
    print(f"{len(pending)} quarantaine(s) en attente de validation dans le tableau de bord.")
    return 0


def cmd_verify(cfg, args) -> int:
    result = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"]).verify_audit()
    print(f"Journal d'audit : {result['records']} lignes - {'INTÈGRE' if result['ok'] else 'ALTÉRÉ'}")
    for p in result["problems"][:20]:
        print("  -", p)
    return 0 if result["ok"] else 2


def cmd_report(cfg, args) -> int:
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    text = incident_report(store, args.incident_id)
    out = Path(cfg["paths"]["reports_dir"]) / f"{args.incident_id}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"Rapport écrit : {out}")
    return 0


def cmd_reset(cfg, args) -> int:
    if not args.yes:
        print("Ajoutez --yes pour confirmer l'effacement de la base, du journal, des modèles et des rapports.")
        return 1
    p = cfg["paths"]
    for f in (p["database"], p["audit_jsonl"]):
        Path(f).unlink(missing_ok=True)
    for d in (p["models_dir"], p["reports_dir"]):
        shutil.rmtree(d, ignore_errors=True)
    print("État du laboratoire réinitialisé (les journaux simulés sont conservés).")
    return 0


def cmd_demo(cfg, args) -> int:
    args.attacks = 8
    print("1/4 Simulation des journaux"); cmd_simulate(cfg, args)
    print("\n2/4 Entraînement"); cmd_train(cfg, args)
    args.dataset = "test_day.jsonl"
    print("\n3/4 Évaluation"); cmd_evaluate(cfg, args)
    print("\n4/4 Adaptation"); return cmd_adapt(cfg, args)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    logging.basicConfig(level=logging.ERROR, format="%(levelname)s %(name)s : %(message)s")
    parser = argparse.ArgumentParser(prog="cybertron", description="CyberTron - agent IA de cybersécurité (labo)")
    parser.add_argument("--config", help="fichier de configuration (défaut : config/settings.yaml)")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("simulate"); p.add_argument("--attacks", type=int, default=8, help="scénarios par type")
    sub.add_parser("train")
    p = sub.add_parser("evaluate"); p.add_argument("--dataset", default="test_day.jsonl")
    sub.add_parser("adapt")
    p = sub.add_parser("run"); p.add_argument("--dataset", default="live_stream.jsonl")
    p.add_argument("--no-llm", action="store_true", help="utiliser seulement les modèles de phrases")
    sub.add_parser("verify-audit")
    p = sub.add_parser("report"); p.add_argument("incident_id")
    p = sub.add_parser("reset"); p.add_argument("--yes", action="store_true")
    sub.add_parser("demo")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    handlers = {"simulate": cmd_simulate, "train": cmd_train, "evaluate": cmd_evaluate, "adapt": cmd_adapt,
                "run": cmd_run, "verify-audit": cmd_verify, "report": cmd_report, "reset": cmd_reset,
                "demo": cmd_demo}
    return handlers[args.command](cfg, args)


if __name__ == "__main__":
    raise SystemExit(main())
