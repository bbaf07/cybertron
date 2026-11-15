"""Tests de bout en bout : détection, playbooks, supervision humaine, adaptation."""

import copy

import pytest
from conftest import line, ts

from cybertron.agent import CyberTronAgent
from cybertron.pipeline import evaluate, simulated_review, train
from cybertron.playbooks import AUTO_EXECUTED, ESCALATED, EXECUTED, PENDING, REJECTED
from cybertron.store import Store


@pytest.fixture(scope="module")
def detector(lab_data, tmp_path_factory):
    from cybertron.config import load_config
    d = tmp_path_factory.mktemp("models")
    cfg = load_config(overrides={"paths": {"models_dir": str(d)}})
    return train(cfg, lab_data["train"], save=False)


@pytest.fixture
def agent(cfg, detector):
    return CyberTronAgent(cfg, store=Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"]),
                          detector=copy.deepcopy(detector))


def brute_force_lines(ip="198.51.100.66", n=12):
    return [line(type="auth", timestamp=ts(i * 2), user="alice", src_ip=ip, status="failure") for i in range(n)]


def abuse_lines(user="carol", n=15):
    return [line(type="privilege", timestamp=ts(i * 40), user=user, command="sudo cat /etc/shadow",
                 required_level="root", granted=i % 2 == 0) for i in range(n)]


def test_force_brute_alerte_et_blocage_en_moins_de_5s(agent):
    created = agent.ingest_lines(brute_force_lines())
    assert len(created) == 1                                   # une seule alerte (regroupement)
    inc = created[0]
    assert inc["attack_type"] == "brute_force" and inc["playbook"] == "PB-ALERT-BLOCK"
    assert inc["status"] == AUTO_EXECUTED and inc["latency_ms"] < 5000
    assert agent.store.blocked_ips()[0]["ip"] == "198.51.100.66"
    stored = agent.store.get_incident(inc["incident_id"])
    assert stored["event_count"] > 1
    assert "R-BF-01" in stored["trigger"]                     # la signature confirme l'incident
    assert inc["explanation"] and inc["explanation_mode"].startswith("fallback")


def test_succes_apres_rafale_passe_en_critique(agent):
    lines = brute_force_lines(ip="198.51.100.77", n=8)
    lines.append(line(type="auth", timestamp=ts(17), user="alice", src_ip="198.51.100.77", status="success"))
    inc = agent.ingest_lines(lines)[0]
    stored = agent.store.get_incident(inc["incident_id"])
    assert "R-BF-02" in stored["trigger"] and stored["severity"] == "Critique"
    assert agent.store.audit_records(record_type="detection_update")


def test_succes_apres_rafale_escalade_au_responsable_soc(agent):
    """R-BF-02 : alerte + blocage + escalade (ticket P1 et notification du responsable SOC)."""
    lines = brute_force_lines(ip="198.51.100.78", n=8)
    lines.append(line(type="auth", timestamp=ts(17), user="alice", src_ip="198.51.100.78", status="success"))
    inc = agent.ingest_lines(lines)[0]
    stored = agent.store.get_incident(inc["incident_id"])
    assert stored["playbook"] == "PB-BF-COMPROMIS" and stored["status"] == AUTO_EXECUTED
    assert agent.store.blocked_ips()[0]["ip"] == "198.51.100.78"
    tickets = agent.store.tickets()
    assert len(tickets) == 1 and tickets[0]["assignee"] == "responsable SOC" and tickets[0]["priority"] == "P1"
    assert agent.store.notifications(inc["incident_id"])[0]["recipient"] == "responsable SOC"
    assert "escalade" in stored["action_taken"]
    assert agent.store.audit_records(record_type="playbook_update", incident_id=inc["incident_id"])
    # un autre succès dans la même rafale ne crée pas de second ticket
    agent.ingest_lines([line(type="auth", timestamp=ts(19), user="alice", src_ip="198.51.100.78", status="success")])
    assert len(agent.store.tickets()) == 1


def test_rafale_sans_succes_pas_d_escalade(agent):
    agent.ingest_lines(brute_force_lines(ip="198.51.100.79", n=12))
    assert agent.store.tickets() == [] and agent.store.notifications() == []


def test_abus_de_privileges_verrouille_en_attente_humaine(agent):
    inc = agent.ingest_lines(abuse_lines())[0]
    assert inc["attack_type"] == "privilege_abuse" and inc["status"] == PENDING
    assert agent.store.quarantined_accounts() == []           # rien n'est exécuté sans humain


def test_validation_humaine_approve_reject_escalate(agent):
    ids = [agent.ingest_lines(abuse_lines(user=u))[0]["incident_id"] for u in ("carol", "david", "emma")]
    with pytest.raises(ValueError):
        agent.human_decision(ids[0], "approve", "analyste.n1", "  ")          # justification obligatoire
    assert agent.human_decision(ids[0], "approve", "analyste.n1", "commandes sensibles")["status"] == EXECUTED
    assert agent.store.quarantined_accounts()[0]["user"] == "carol"
    assert agent.human_decision(ids[1], "reject", "analyste.n1", "maintenance prévue")["status"] == REJECTED
    assert any(f["label"] == "false_positive" for f in agent.store.pending_feedback())
    assert agent.human_decision(ids[2], "escalate", "analyste.n2", "à confirmer")["status"] == ESCALATED
    with pytest.raises(ValueError):
        agent.human_decision(ids[0], "reject", "analyste.n1", "trop tard")      # déjà décidé
    decisions = agent.store.audit_records(record_type="human_decision")
    assert [d["human_operator_id"] for d in decisions] == ["analyste.n1", "analyste.n1", "analyste.n2"]
    assert agent.store.verify_audit()["ok"]


def exfil_lines(src="10.0.1.13", n=6):
    return [line(type="network", timestamp=ts(i * 15), src_ip=src, dst_ip="203.0.113.9", dst_port=443,
                 bytes_out=30_000_000, requests=10) for i in range(n)]


def test_trafic_anormal_alerte_immediate_escalade_en_attente_humaine(agent):
    inc = agent.ingest_lines(exfil_lines())[0]
    assert inc["attack_type"] == "abnormal_traffic" and inc["playbook"] == "PB-ESCALATE"
    assert inc["status"] == PENDING and "alerte affichée" in inc["action_taken"]
    assert agent.store.tickets() == [] and agent.store.notifications() == []   # rien sans validation humaine


def test_trafic_anormal_escalade_validee_cree_ticket_et_notification(agent):
    inc = agent.ingest_lines(exfil_lines())[0]
    done = agent.human_decision(inc["incident_id"], "approve", "analyste.n1", "exfiltration confirmée")
    assert done["status"] == ESCALATED and "ticket" in done["action_taken"]
    ticket = agent.store.tickets()[0]
    assert ticket["incident_id"] == inc["incident_id"] and ticket["assignee"] == "analyste SOC"
    assert agent.store.notifications(inc["incident_id"])[0]["recipient"] == "analyste SOC"
    assert agent.store.quarantined_accounts() == []                 # valider une escalade ne met rien en quarantaine
    assert agent.store.audit_records(record_type="human_decision")[0]["human_operator_id"] == "analyste.n1"


def test_trafic_anormal_rejet_et_escalade_directe(agent):
    a = agent.ingest_lines(exfil_lines(src="10.0.1.13"))[0]
    b = agent.ingest_lines(exfil_lines(src="10.0.1.14"))[0]
    assert agent.human_decision(a["incident_id"], "reject", "analyste.n1", "sauvegarde prévue")["status"] == REJECTED
    assert agent.store.tickets() == []
    assert any(f["label"] == "false_positive" and f["source"] == "network" for f in agent.store.pending_feedback())
    assert agent.human_decision(b["incident_id"], "escalate", "analyste.n1", "gravité forte")["status"] == ESCALATED
    assert agent.store.tickets()[0]["assignee"] == "responsable SOC"
    with pytest.raises(ValueError):
        agent.human_decision(b["incident_id"], "approve", "analyste.n1", "déjà décidé")


def test_journal_audit_trace_chaque_detection(agent):
    agent.ingest_lines(brute_force_lines())
    rec = agent.store.audit_records(record_type="detection")[0]
    assert rec["raw_log_snapshot"]["user"] == "alice"
    # la rafale peut être repérée par le ML avant que la signature R-BF-01 n'atteigne son seuil
    assert rec["detection_metadata"]["trigger"] in ("R-BF-01", "One-Class SVM")
    assert rec["detection_metadata"]["confidence"] > 0
    assert rec["action_proposed"] and rec["action_taken"] and rec["llm_explanation"]


def test_retour_analyste_puis_reentrainement(agent, cfg, lab_data):
    inc = agent.ingest_lines(abuse_lines())[0]
    agent.label_incident(inc["incident_id"], "false_positive", "analyste.n1", "test")
    res = agent.retrain("analyste.n1", validation_events=lab_data["validation"])
    assert res["to_version"] == res["from_version"] + 1 and res["examples_used"] >= 1
    assert res["kept_version"] in (res["from_version"], res["to_version"])
    assert agent.store.pending_feedback() == []
    assert agent.store.audit_records(record_type="retrain")[-1]["decision"] in ("promote", "rollback")


def _adapt(detector, review, attacks=True):
    adapted = copy.deepcopy(detector)
    for source, vectors in review["normals"].items():
        for v in vectors:
            adapted.add_feedback(source, v, is_attack=False)
    if attacks:
        for source, vectors in review["attacks"].items():
            for v in vectors:
                adapted.add_feedback(source, v, is_attack=True)
    adapted.retrain()
    return adapted


def test_promotion_refusee_si_le_modele_se_degrade(agent, cfg, lab_data):
    """Retours empoisonnés (de vraies attaques de force brute déclarées normales) : la candidate perd du
    rappel sur la journée de validation (la pulvérisation n'est vue que par le ML), elle est rejetée et
    l'ancien modèle reste en service. (Pour l'abus de privilèges et le trafic, les signatures R-PA et R-TR
    gardent le rappel : le même empoisonnement n'y suffit pas.)"""
    from cybertron.ml import read_registry
    agent.detector.save(cfg["paths"]["models_dir"])
    version = agent.detector.version
    poisoned = 0
    from cybertron.features import FeatureEngine, vector
    eng = FeatureEngine()
    for e in lab_data["feedback"]:
        f = eng.compute(e)
        if e.truth.get("label") == "brute_force":
            agent.store.add_feedback(None, "false_positive", e.type, vector(e.type, f), "pirate", "faux retour")
            poisoned += 1
    res = agent.retrain("analyste.n1", validation_events=lab_data["validation"])
    assert poisoned
    assert res["promoted"] is False and res["kept_version"] == version and agent.detector.version == version
    reg = read_registry(cfg["paths"]["models_dir"])
    assert reg[-1]["status"] == "rejeté" and reg[-1]["version"] == res["to_version"]
    assert reg[-1]["promotion"]["kept_version"] == version and "rappel" in reg[-1]["promotion"]["reason"]
    audit = agent.store.audit_records(record_type="retrain")[-1]
    assert audit["decision"] == "rollback" and f"retour au modèle v{version}" in audit["comment"]
    # le modèle courant sur disque est toujours l'ancien
    from cybertron.ml import AnomalyDetector
    assert AnomalyDetector.load(cfg["paths"]["models_dir"]).version == version
    assert agent.store.verify_audit()["ok"]


def test_regle_de_promotion():
    from cybertron.pipeline import promotion_decision
    base = {"recall": 0.9, "precision": 0.8, "f1": 0.847}
    assert promotion_decision(base, {"recall": 0.9, "precision": 0.85, "f1": 0.874})[0]
    assert promotion_decision(base, dict(base))[0]                                     # au moins égal
    assert not promotion_decision(base, {"recall": 0.85, "precision": 1.0, "f1": 0.92})[0]   # rappel en baisse
    assert not promotion_decision(base, {"recall": 0.9, "precision": 0.7, "f1": 0.78})[0]
    assert promotion_decision(base, {"recall": 1.0, "precision": 0.79, "f1": 0.883})[0]    # F1 meilleur


def test_memoire_d_attaques_ignore_les_exemples_indiscernables_du_normal(detector, lab_data):
    import numpy as np
    adapted = copy.deepcopy(detector)
    normal_like = lab_data["train"][0]
    from cybertron.features import FeatureEngine, vector
    v = vector(normal_like.type, FeatureEngine().compute(normal_like))
    adapted.add_feedback(normal_like.type, v, is_attack=True)       # un « exemple d'attaque » identique au normal
    adapted.retrain()
    model = adapted.models[normal_like.type]
    assert model.memory_size == 0 and model.memory_ignored == 1
    assert not adapted.memory_batch(normal_like.type, [v]).any()
    base = np.asarray(detector._base[normal_like.type][:2000])
    assert not model.memory_hits(base).any()


def test_objectifs_de_performance(cfg, detector, lab_data):
    """Rappel ≥ 90 %, faux positifs ≤ 10 %, réponse < 5 s ; adaptation sans régression (attaques connues) ;
    P4 : au moins +10 points de détection sur des variantes jamais vues (journée de test distincte)."""
    before = evaluate(cfg, detector, lab_data["test"])
    assert before["recall"] >= 0.90
    assert before["false_positive_rate"] <= 0.10
    assert before["latency_ms_max"] < 5000

    # Attaques connues : le rappel est déjà à 100 %, le gain porte sur la précision (faux positifs retirés)
    adapted = _adapt(detector, simulated_review(cfg, detector, lab_data["feedback"]))
    after = evaluate(cfg, adapted, lab_data["test"])
    assert after["recall"] >= before["recall"]
    assert after["precision"] >= before["precision"] and after["false_incidents"] <= before["false_incidents"]

    # Nouvelles variantes : le modèle de départ les manque, les exemples signalés par l'analyste les font détecter
    nb = evaluate(cfg, detector, lab_data["novel_test"])
    na = evaluate(cfg, _adapt(detector, simulated_review(cfg, detector, lab_data["novel_feedback"])),
                  lab_data["novel_test"])
    assert nb["recall"] < 1.0
    assert (na["recall"] - nb["recall"]) * 100 >= cfg["sla"]["target_adaptation_gain_points"]
    assert na["false_positive_rate"] <= 0.10 and na["precision"] >= 0.85
