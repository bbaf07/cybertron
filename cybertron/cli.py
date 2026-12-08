"""Interface en ligne de commande : ``python -m cybertron <commande>``.

Commandes :
  simulate      génère les journaux simulés du laboratoire (data/*.jsonl)
  train         entraîne les modèles d'anomalies sur la base normale (--depuis-reels : journaux réels)
  evaluate      mesure rappel, faux positifs, précision et temps de réponse
  adapt         boucle d'adaptation : retours analyste, réentraînement, mesures avant / après
  run           rejoue un flux dans l'agent (base persistante, utilisée par le tableau de bord)
  verify-audit  vérifie l'intégrité du journal d'audit (chaîne SHA-256)
  bench         mesure le débit, le temps d'entraînement et la mémoire (P5, P9, P10)
  bilan         écrit le rapport avant / après (F17) dans docs/rapports (Markdown, HTML, JSON)
  inject        injecte une attaque simulée (scénario de config/scenarios.yaml ou fichier JSONL)
  ecouter       connecteur de journaux réels (auth.log, Zeek conn.log, rsyslog, Apache) : analyse ou collecte
  score         score du modèle web pour chaque requête d'un journal (montrer comment le ML juge)
  actions       liste les actions réelles (mode real) : blocages, verrouillages, annulations
  annuler       annule une action réelle (déblocage d'IP, déverrouillage de compte)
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
    if getattr(args, "dvwa", None):
        from .dvwa import write_rehearsal
        for name, path in write_rehearsal(args.dvwa).items():
            print(f"  {name:<9} {path} ({sum(1 for _ in open(path, encoding='utf-8'))} lignes Apache/rsyslog)")
        return 0
    counts = generate_datasets(cfg["paths"]["data_dir"], attacks_per_type=args.attacks)
    for name, n in counts.items():
        print(f"  {name:<22} {n:>7} événements")
    return 0


def cmd_train(cfg, args) -> int:
    if getattr(args, "depuis_reels", False):
        return cmd_train_real(cfg, args)
    stats = ParseStats()
    events = read_jsonl(Path(cfg["paths"]["data_dir"]) / "train_normal.jsonl", stats)
    detector = train(cfg, events)
    print(f"Modèle v{detector.version} entraîné sur {stats.accepted} événements normals "
          f"({stats.rejected} lignes rejetées).")
    for source, model in detector.models.items():
        print(f"  {source:<10} {model.n_samples:>6} échantillons, seuil {model.threshold:.4f}")
    return 0


def _real_normal_path(cfg, args=None) -> Path:
    if args is not None and getattr(args, "fichier", None):
        return Path(args.fichier)
    return Path(cfg["paths"].get("real_normal") or Path(cfg["paths"]["data_dir"]) / "reels_normaux.jsonl")


def cmd_train_real(cfg, args) -> int:
    from .pipeline import train_from_real
    path = _real_normal_path(cfg, args)
    if not path.exists():
        print(f"Aucun journal réel collecté ({path}) : lancez `python -m cybertron ecouter --collecter`.")
        return 1
    stats = ParseStats()
    real = read_jsonl(path, stats)
    validation = read_jsonl(args.validation) if args.validation else None
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    try:
        r = train_from_real(cfg, real, args.operateur, store, include_simulated=not args.reels_seulement,
                            validation_events=validation)
    except RuntimeError as exc:
        print(exc)
        return 1
    src = ", ".join(f"{k} {v}" for k, v in r["real_by_source"].items())
    print(f"Journaux réels normaux : {r['real_events']} ({src}), {stats.rejected} ligne(s) rejetée(s) ; "
          f"base simulée gardée : {r['simulated_events']} événements.")
    if r["sources_without_model"]:
        print(f"Attention : aucune donnée pour {', '.join(r['sources_without_model'])} (pas de modèle pour cette source).")
    print(f"Promotion conditionnelle : {r['reason']}")
    print(f"Modèle en service : v{r['kept_version']} (candidate v{r['candidate_version']}).")
    return 0


def cmd_listen(cfg, args) -> int:
    from .connector import ConnectorError, RealLogConnector, records_to_jsonl
    try:
        conn = RealLogConnector(cfg, from_start=False if args.depuis_fin else None)
    except ConnectorError as exc:
        print(exc)
        return 2
    if not conn.enabled:
        print("Connecteur désactivé : mettez connector.enabled à true dans config/settings.yaml.")
        return 1
    if not conn.sources:
        print("Aucune source active dans connector.sources.")
        return 1
    for src in conn.sources:
        print(f"  source {src.status.name:<10} {src.kind:<9} {src.path}{'' if src.path.exists() else '  (absent pour le moment)'}")
    out = _real_normal_path(cfg)
    agent = None
    if not args.collecter:
        agent = CyberTronAgent(cfg, explain=not args.no_llm)
        print(f"Réponses : {agent.responder.describe() if agent.responder else 'simulées (response.mode: simulated)'}.")
        if agent.detector is None:
            print("Attention : aucun modèle ML, seules les signatures sont actives.")
    else:
        print(f"Collecte des journaux normaux (aucune détection) vers {out}.")
    totals = {"events": 0, "incidents": 0}

    def handle(records):
        if args.collecter:
            records_to_jsonl(records, out)
            totals["events"] += len(records)
            return
        events = conn.to_events(records)
        created = agent.process_stream(events)
        totals["events"] += len(events)
        totals["incidents"] += len(created)
        for inc in created:
            print(f"  {inc['incident_id']}  {inc['attack_type']:<17} {inc['severity']:<9} {inc['entity']:<16} "
                  f"{inc['trigger']:<10} {inc['playbook']} -> {inc['status']} : {inc['action_taken']}")
            print(f"      décision {inc.get('decision_mode')} : {inc.get('decision_reason')}")
            print(f"      explication ({inc.get('explanation_mode')}) : {inc.get('explanation')}")

    try:
        if args.suivre:
            print("Suivi en continu (Ctrl+C pour arrêter)…")
            for records in conn.follow(duration=args.duree):
                handle(records)
        else:
            handle(conn.read_all())
    except KeyboardInterrupt:
        print("\nArrêt demandé.")
    st = conn.status()
    ign = sum(s["ignored"] for s in st["sources"])
    rej = sum(s["rejected"] for s in st["sources"])
    what = "collecté(s)" if args.collecter else f"analysé(s), {totals['incidents']} incident(s) ouvert(s)"
    print(f"{totals['events']} événement(s) {what} ; {ign} ligne(s) sans rapport ignorée(s), {rej} rejetée(s).")
    return 0


def cmd_score(cfg, args) -> int:
    """Montre comment le modèle web juge chaque requête : score, seuil, distance au normal, risque."""
    from datetime import timezone

    from .connector import apache_record, syslog_records
    from .features import engine_from_config, vector
    from .parser import ParseError, parse_record
    detector = AnomalyDetector.load(cfg["paths"]["models_dir"])
    model = detector.models.get("http") if detector else None
    if model is None:
        print("Aucun modèle web : collectez la navigation normale (ecouter --collecter) puis train --depuis-reels.")
        return 1
    print(f"Modèle v{detector.version} : {model.n_samples} requêtes normales apprises, seuil {model.threshold:.4f} "
          "(score sous le seuil = anomalie ; risque >= 90/100 = blocage automatique).")
    engine = engine_from_config(cfg)
    with open(args.fichier, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            try:
                recs = syslog_records(raw, tz=timezone.utc) if raw[:4].isdigit() else [apache_record(raw)]
                event = parse_record((recs or [None])[0])
            except (ParseError, ValueError, TypeError):
                continue
            if event.type != "http":
                continue
            f = engine.compute(event)
            s = float(detector.score_batch("http", [vector("http", f)])[0])
            det = detector.detection("http", f, s)
            if det is None and not args.toutes:
                continue
            verdict = "normal" if det is None else f"ANOMALIE risque {round(det.confidence * 100)}/100"
            dist = model.normal_distance(vector("http", f))
            print(f"  {f['entity']:<15} {f['method']:<5} {(f['endpoint'] + ('?' + f['query'] if f['query'] else ''))[:60]:<60} "
                  f"score {s:+.4f}  distance {dist if dist is None else round(dist, 2)}  {verdict}")
    return 0


def cmd_actions(cfg, args) -> int:
    from .response import ResponseExecutor
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    print(f"Mode de réponse : {ResponseExecutor(cfg, store).describe()}.")
    rows = store.real_actions()
    if not rows:
        print("Aucune action réelle enregistrée.")
    for a in rows:
        print(f"  {a['action_id']}  {a['created_at'][:19]}  {a['kind']:<12} {a['target']:<16} {a['host']:<12} "
              f"{a['status']:<11} {a['incident_id'] or '-'}")
        if args.details:
            print(f"      commande : {' '.join(a['command'] or [])}")
            print(f"      annulation : {' && '.join(' '.join(c) for c in a['rollback'] or [])}")
    return 0


def cmd_rollback(cfg, args) -> int:
    agent = CyberTronAgent(cfg, explain=False)
    try:
        r = agent.rollback_action(args.action_id, args.operateur)
    except KeyError:
        print(f"Action inconnue : {args.action_id}")
        return 2
    except ValueError as exc:
        print(exc)
        return 2
    print(r["text"])
    return 0 if r["ok"] else 1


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
    if getattr(args, "pdf", False):
        from .pdf import markdown_to_pdf
        pdf_out = out.with_suffix(".pdf")
        pdf_out.write_bytes(markdown_to_pdf(text, f"Rapport post-incident {args.incident_id}"))
        print(f"Rapport PDF écrit : {pdf_out}")
    return 0


def cmd_set_role(cfg, args) -> int:
    from . import auth
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    try:
        auth.set_role(cfg, args.name, args.role, "cli", store)
    except ValueError as exc:
        print(exc)
        return 1
    print(f"Rôle de {args.name} : {auth.ROLE_LABELS[args.role]}.")
    return 0


def cmd_web(cfg, args) -> int:
    """Lance l'interface web (Flask). Pour la production : gunicorn "cybertron.web:create_app()" (un seul worker)."""
    from .web import create_app
    app = create_app(cfg)
    host = args.host or cfg.get("web", {}).get("host", "127.0.0.1")
    port = args.port or int(cfg.get("web", {}).get("port", 8501))
    print(f"CyberTron : http://{host}:{port}  (Ctrl+C pour arrêter)")
    app.run(host=host, port=port, threaded=True, debug=False)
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
        name = auth.add_analyst(cfg, args.name, password, replace=args.replace,
                                role="admin" if getattr(args, "admin", False) else "analyst")
    except ValueError as exc:
        print(exc)
        return 1
    label = "administrateur" if getattr(args, "admin", False) else "analyste"
    print(f"Compte {label} {name} {'mis à jour' if args.replace else 'créé'} ({auth.analysts_path(cfg)}).")
    return 0


def cmd_list_analysts(cfg, args) -> int:
    from . import auth
    accounts = auth.list_accounts(cfg)
    print("\n".join(f"{a['name']}\t{auth.ROLE_LABELS[a['role']]}" for a in accounts) if accounts
          else "Aucun compte : python -m cybertron add-analyst <nom> --admin (ou inscrivez-vous sur la page web)")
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


def cmd_inject(cfg, args) -> int:
    from .injection import ScenarioError, inject, scenarios_from_config
    try:
        book = scenarios_from_config(cfg)
        if args.liste or not (args.scenario or args.fichier):
            print("Scénarios disponibles (config/scenarios.yaml) :")
            for name, sc in book.scenarios.items():
                print(f"  {name:<22} {sc['label']} [{sc['attack_type']}, {sc['params']['count']} événements]")
            print("\nExemple : python -m cybertron inject force-brute-rapide --ip 198.51.100.77 --intensite 2")
            return 0
        if args.fichier:
            path = Path(args.fichier)
            if not path.exists():
                print(f"Fichier introuvable : {path}")
                return 2
            lines, origin = path.read_text(encoding="utf-8").splitlines(), f"fichier {path.name}"
        else:
            events = book.generate(args.scenario, ip=args.ip, user=args.user, intensity=args.intensite, seed=args.graine)
            lines, origin = [json.dumps(e, ensure_ascii=False) for e in events], f"scénario {args.scenario}"
    except ScenarioError as exc:
        print(f"Refusé : {exc}")
        return 2
    if args.sortie:
        Path(args.sortie).write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"{len(lines)} événement(s) écrits dans {args.sortie} (rien n'a été injecté).")
        return 0
    agent = CyberTronAgent(cfg, explain=not args.no_llm)
    if agent.detector is None:
        print("Attention : aucun modèle ML (lancez `python -m cybertron demo`), seules les signatures sont actives.")
    r = inject(agent, lines, operator=args.operateur, origin=origin)
    for refused in r["refused"]:
        print(f"  ligne refusée, {refused}")
    print(f"Injection « {origin} » : {r['lines']} événement(s) envoyés à l'agent, {r['invalid']} ligne(s) invalide(s), "
          f"{len(r['refused'])} refusée(s), {len(r['incidents'])} incident(s) ouvert(s).")
    for inc in filter(None, map(agent.store.get_incident, dict.fromkeys(r["incidents"]))):
            print(f"  {inc['incident_id']}  {inc['attack_type']:<17} {inc['severity']:<9} {inc['entity']:<16} "
                  f"{inc['trigger']:<10} {inc['playbook']} -> {inc['status']}")
    if r["incidents"]:
        print("Détails et décisions dans l'interface web (python -m cybertron web).")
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
    p.add_argument("--dvwa", metavar="DOSSIER",
                   help="écrire des journaux DVWA de répétition (navigation normale et attaques) dans ce dossier")
    p = sub.add_parser("score", help="score du modèle web pour chaque requête d'un journal (démonstration ML)")
    p.add_argument("fichier", help="journal Apache brut ou distant.log (rsyslog)")
    p.add_argument("--toutes", action="store_true", help="afficher aussi les requêtes jugées normales")
    p = sub.add_parser("train", help="entraîne le modèle (base simulée, ou --depuis-reels)")
    p.add_argument("--depuis-reels", action="store_true",
                   help="entraîner sur les journaux réels normaux collectés (ecouter --collecter)")
    p.add_argument("--fichier", help="fichier JSONL de journaux réels (défaut : data/reels_normaux.jsonl)")
    p.add_argument("--reels-seulement", action="store_true", help="ne pas garder la base normale simulée")
    p.add_argument("--validation", help="journée de validation pour la promotion (défaut : data/validation_day.jsonl)")
    p.add_argument("--operateur", default="cli", help="nom inscrit dans le journal d'audit")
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
    p = sub.add_parser("inject", help="injecter une attaque simulée dans l'agent (laboratoire uniquement)")
    p.add_argument("scenario", nargs="?", help="nom du scénario (voir --liste)")
    p.add_argument("--ip", help="IP source (plages de documentation RFC 5737 ou réseau du labo 10.0.0.0/8)")
    p.add_argument("--user", help="compte visé ou utilisé")
    p.add_argument("--intensite", type=float, default=1.0, help="multiplie le nombre d'événements (0,1 à 10)")
    p.add_argument("--fichier", help="fichier JSONL d'événements personnalisés à injecter")
    p.add_argument("--liste", action="store_true", help="afficher les scénarios disponibles")
    p.add_argument("--sortie", help="écrire les événements générés dans ce fichier au lieu de les injecter")
    p.add_argument("--graine", type=int, help="graine aléatoire (injection reproductible)")
    p.add_argument("--operateur", default="cli", help="nom inscrit dans le journal d'audit")
    p.add_argument("--no-llm", action="store_true", help="utiliser seulement les modèles de phrases")
    p = sub.add_parser("ecouter", help="connecteur de journaux réels (auth.log, Zeek conn.log, rsyslog)")
    p.add_argument("--suivre", action="store_true", help="suivre les fichiers en continu (comme tail -F)")
    p.add_argument("--duree", type=float, help="durée maximale du suivi, en secondes")
    p.add_argument("--depuis-fin", action="store_true", help="ignorer les lignes déjà présentes dans les fichiers")
    p.add_argument("--collecter", action="store_true",
                   help="collecter des journaux normaux pour l'apprentissage (aucune détection)")
    p.add_argument("--no-llm", action="store_true", help="utiliser seulement les modèles de phrases")
    p = sub.add_parser("actions", help="actions réelles (mode real) et leur statut")
    p.add_argument("--details", action="store_true", help="afficher les commandes et leur annulation")
    p = sub.add_parser("annuler", help="annuler une action réelle (déblocage, déverrouillage)")
    p.add_argument("action_id"); p.add_argument("--operateur", required=True, help="nom inscrit dans l'audit")
    p = sub.add_parser("report"); p.add_argument("incident_id"); p.add_argument("--pdf", action="store_true", help="écrire aussi le PDF")
    p = sub.add_parser("reset"); p.add_argument("--yes", action="store_true")
    sub.add_parser("demo")
    p = sub.add_parser("add-analyst", help="créer un compte analyste (mot de passe demandé)")
    p.add_argument("name"); p.add_argument("--replace", action="store_true", help="changer le mot de passe")
    p.add_argument("--admin", action="store_true", help="créer un administrateur (qui attribue les rôles)")
    p.add_argument("--password-stdin", action="store_true", help="lire le mot de passe sur l'entrée standard")
    sub.add_parser("list-analysts")
    p = sub.add_parser("remove-analyst"); p.add_argument("name")
    p = sub.add_parser("set-role", help="changer le rôle d'un compte (user, analyst, admin)")
    p.add_argument("name"); p.add_argument("role", choices=("user", "analyst", "admin"))
    p = sub.add_parser("web", help="lancer l'interface web (Adminator)")
    p.add_argument("--host"); p.add_argument("--port", type=int)
    p = sub.add_parser("validate", help="validation croisée des réglages du One-Class SVM")
    p.add_argument("--selection", type=int, default=5, help="mondes simulés pour choisir")
    p.add_argument("--holdout", type=int, default=5, help="mondes simulés pour contrôler")
    p.add_argument("--train-days", type=int, default=10, help="journées normales d'apprentissage par monde")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    handlers = {"simulate": cmd_simulate, "train": cmd_train, "evaluate": cmd_evaluate, "adapt": cmd_adapt,
                "run": cmd_run, "verify-audit": cmd_verify, "report": cmd_report, "reset": cmd_reset,
                "demo": cmd_demo, "validate": cmd_validate, "bench": cmd_bench, "bilan": cmd_bilan, "inject": cmd_inject,
                "ecouter": cmd_listen, "actions": cmd_actions, "annuler": cmd_rollback, "score": cmd_score,
                "add-analyst": cmd_add_analyst, "list-analysts": cmd_list_analysts, "remove-analyst": cmd_remove_analyst,
                "set-role": cmd_set_role, "web": cmd_web}
    return handlers[args.command](cfg, args)


if __name__ == "__main__":
    raise SystemExit(main())
