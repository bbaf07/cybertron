"""Interface en ligne de commande : ``python -m cybertron <commande>``.

Commandes :
  simulate      génère les journaux simulés du laboratoire (data/*.jsonl)
  train         entraîne les modèles d'anomalies sur la base normale
  evaluate      mesure rappel, faux positifs, précision et temps de réponse
  adapt         boucle d'adaptation : retours analyste, réentraînement, mesures avant / après
  run           rejoue un flux dans l'agent (base persistante, utilisée par le tableau de bord)
  verify-audit  vérifie l'intégrité du journal d'audit (chaîne SHA-256)
  bench         mesure le débit, le temps d'entraînement et la mémoire (P5, P9, P10)
  bilan         écrit le rapport avant / après (F17) dans docs/rapports (Markdown, HTML, JSON)
  report        génère le rapport post-incident Markdown d'un incident
  reset         efface la base, le journal d'audit, les modèles et les rapports
  demo          enchaîne simulate, train, evaluate, adapt (attaques connues) et adapt --scenario nouvelles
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
    from .pipeline import SCENARIOS
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    scenario = getattr(args, "scenario", "connues")
    report = run_adaptation(cfg, store, scenario)
    title = " - nouvelles attaques" if scenario == "nouvelles" else ""
    _print_metrics("Avant réentraînement" + title, report["before"])
    _print_metrics("Après réentraînement" + title, report["after"])
    p = report["promotion"]
    print(f"\nPromotion conditionnelle : {p['reason']}")
    print(f"Modèle en service : v{p['kept_version']} (candidate v{p['candidate_version']}).")
    print(f"Gain de détection (rappel) : {report['recall_gain_points']:+} points, précision "
          f"{report['precision_gain_points']:+} points, F1 {report['f1_gain_points']:+} points "
          f"(cible P4 : +{cfg['sla']['target_adaptation_gain_points']} points de détection).")
    print(f"Rapport : {Path(cfg['paths']['reports_dir']) / (SCENARIOS[scenario]['report'] + '.md')}")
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
    print(f"{len(pending)} action(s) en attente de validation humaine dans le tableau de bord "
          "(quarantaines et escalades).")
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
    print("1/5 Simulation des journaux"); cmd_simulate(cfg, args)
    print("\n2/5 Entraînement"); cmd_train(cfg, args)
    args.dataset = "test_day.jsonl"
    print("\n3/5 Évaluation"); cmd_evaluate(cfg, args)
    print("\n4/5 Adaptation (attaques connues)"); args.scenario = "connues"; cmd_adapt(cfg, args)
    print("\n5/5 Adaptation (nouvelles attaques jamais vues)"); args.scenario = "nouvelles"
    return cmd_adapt(cfg, args)


def cmd_add_analyst(cfg, args) -> int:
    import getpass
    from . import auth
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Mot de passe (10 caractères au moins) : ")
        if getpass.getpass("Confirmez le mot de passe : ") != password:
            print("Les deux mots de passe diffèrent : compte non créé.")
            return 1
    try:
        name = auth.add_analyst(cfg, args.name, password, replace=args.replace)
    except ValueError as exc:
        print(exc)
        return 1
    print(f"Compte analyste {name} {'mis à jour' if args.replace else 'créé'} ({auth.analysts_path(cfg)}).")
    return 0


def cmd_list_analysts(cfg, args) -> int:
    from . import auth
    names = auth.list_analysts(cfg)
    print("\n".join(names) if names else "Aucun compte analyste : python -m cybertron add-analyst <nom>")
    return 0


def cmd_remove_analyst(cfg, args) -> int:
    from . import auth
    ok = auth.remove_analyst(cfg, args.name)
    print(f"Compte {args.name} supprimé." if ok else f"Aucun compte {args.name}.")
    return 0 if ok else 1


def cmd_bench(cfg, args) -> int:
    from .bench import run_bench
    r = run_bench(cfg)
    t, m = r["training"], r["memory"]
    print(f"Entraînement (P9, cible ≤ 300 s) : {t['fit_seconds']} s sur {t['events']} événements "
          f"(+ {t['load_seconds']} s de lecture).")
    for name, x in r["throughput"].items():
        print(f"Débit (P5, cible ≥ 200 év./s) sur {name} : {x['events_per_second']} év./s "
              f"({x['events']} événements en {x['seconds']} s, {x['incidents']} incidents)")
    print(f"Débit global : {r['throughput_overall_events_per_second']} év./s")
    rss = f", pic du processus {m['process_peak_rss_mb']} Mo" if m["process_peak_rss_mb"] else ""
    print(f"Mémoire (P10, cible ≤ 2 Go hors LLM) : pic Python {m['tracemalloc_peak_mb']} Mo{rss}.")
    print(f"Résultats : {Path(cfg['paths']['reports_dir']) / 'bench.json'}")
    return 0


def cmd_bilan(cfg, args) -> int:
    from .bilan import build
    build(cfg, worlds=args.mondes, out_dir=args.out)
    out = Path(args.out) if args.out else Path(__file__).resolve().parent.parent / "docs" / "rapports"
    print(f"Rapport F17 : {out / 'rapport_avant_apres.md'} (et .html, .json)")
    return 0


def cmd_validate(cfg, args) -> int:
    from .validation import run_validation
    print(f"Validation croisée : {args.selection} mondes de sélection, {args.holdout} mondes de contrôle "
          f"({args.train_days} journées d'apprentissage chacun). Compter quelques minutes.")
    r = run_validation(cfg, args.selection, args.holdout, args.train_days)
    for s in r["chosen"]:
        cur, new = r["current"][s], r["chosen"][s]
        print(f"  {s:9} actuel nu {cur[0]}, gamma {cur[1]}  ->  choisi nu {new[0]}, gamma {new[1]}")
    for name in ("actuel", "choisi"):
        h = r["holdout"][name]
        print(f"  contrôle, réglage {name} : rappel {_pct(h['recall']['mean'])} (min {_pct(h['recall']['min'])}), "
              f"faux positifs {_pct(h['false_positive_rate']['mean'])}, précision {_pct(h['precision']['mean'])} "
              f"(min {_pct(h['precision']['min'])})")
    print(f"Rapport : {Path(cfg['paths']['reports_dir']) / 'validation_report.md'}")
    return 0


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
    p = sub.add_parser("adapt", help="boucle d'adaptation avec promotion conditionnelle")
    p.add_argument("--scenario", choices=["connues", "nouvelles"], default="connues",
                   help="attaques connues (défaut) ou nouvelles variantes jamais vues (mesure P4)")
    p = sub.add_parser("run"); p.add_argument("--dataset", default="live_stream.jsonl")
    p.add_argument("--no-llm", action="store_true", help="utiliser seulement les modèles de phrases")
    sub.add_parser("verify-audit")
    sub.add_parser("bench", help="débit (P5), temps d'entraînement (P9) et mémoire (P10)")
    p = sub.add_parser("bilan", help="rapport avant / après F17 dans docs/rapports (après demo et bench)")
    p.add_argument("--mondes", type=int, default=5, help="mondes indépendants pour la robustesse (0 : aucun)")
    p.add_argument("--out", help="dossier de sortie (défaut : docs/rapports)")
    p = sub.add_parser("report"); p.add_argument("incident_id")
    p = sub.add_parser("reset"); p.add_argument("--yes", action="store_true")
    sub.add_parser("demo")
    p = sub.add_parser("add-analyst", help="créer un compte analyste (mot de passe demandé)")
    p.add_argument("name"); p.add_argument("--replace", action="store_true", help="changer le mot de passe")
    p.add_argument("--password-stdin", action="store_true", help="lire le mot de passe sur l'entrée standard")
    sub.add_parser("list-analysts")
    p = sub.add_parser("remove-analyst"); p.add_argument("name")
    p = sub.add_parser("validate", help="validation croisée des réglages du One-Class SVM")
    p.add_argument("--selection", type=int, default=5, help="mondes simulés pour choisir")
    p.add_argument("--holdout", type=int, default=5, help="mondes simulés pour contrôler")
    p.add_argument("--train-days", type=int, default=10, help="journées normales d'apprentissage par monde")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    handlers = {"simulate": cmd_simulate, "train": cmd_train, "evaluate": cmd_evaluate, "adapt": cmd_adapt,
                "run": cmd_run, "verify-audit": cmd_verify, "report": cmd_report, "reset": cmd_reset,
                "demo": cmd_demo, "validate": cmd_validate, "bench": cmd_bench, "bilan": cmd_bilan,
                "add-analyst": cmd_add_analyst, "list-analysts": cmd_list_analysts, "remove-analyst": cmd_remove_analyst}
    return handlers[args.command](cfg, args)


if __name__ == "__main__":
    raise SystemExit(main())
