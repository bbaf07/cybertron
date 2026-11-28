"""Playbooks configurables (config/playbooks.yaml) : validation, choix par règle ou gravité, étapes."""

import copy
from pathlib import Path

import pytest
import yaml
from conftest import line, ts

from cybertron.agent import CyberTronAgent
from cybertron.config import load_config
from cybertron.playbooks import (AUTO_EXECUTED, DEFAULT_FILE, EXECUTED, PENDING, PlaybookBook,
                                 PlaybookConfigError)
from cybertron.store import Store


def default_data() -> dict:
    return yaml.safe_load(DEFAULT_FILE.read_text(encoding="utf-8"))


def test_fichier_par_defaut_valide_et_table_de_decision():
    book = PlaybookBook.load()
    assert book.select("brute_force", "R-BF-01", "signature", "Élevé")["id"] == "PB-ALERT-BLOCK"
    assert book.select("brute_force", "R-BF-01 + R-BF-02", "signature", "Critique")["id"] == "PB-BF-COMPROMIS"
    pq = book.select("privilege_abuse", "One-Class SVM", "ml", "Critique")
    assert pq["id"] == "PB-QUARANTINE" and pq["requires_human"]
    assert book.select("abnormal_traffic", "One-Class SVM", "ml", "Élevé")["id"] == "PB-ESCALATE"
    # plusieurs playbooks pour un même type : la gravité départage
    assert book.select("abnormal_traffic", "One-Class SVM", "ml", "Faible")["id"] == "PB-TRAFIC-SURVEILLANCE"


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d["playbooks"]["PB-ALERT-BLOCK"]["steps"].append({"action": "effacer_disque"}), "action inconnue"),
    (lambda d: d["playbooks"]["PB-ALERT-BLOCK"]["steps"].append({"action": "ticket", "couleur": "rouge"}),
     "paramètre inconnu"),
    (lambda d: d["playbooks"]["PB-ESCALATE"]["steps"][1].update(priority="P9"), "priorité"),
    (lambda d: d["playbooks"]["PB-QUARANTINE"]["steps"][1].update(requires_human="oui"), "requires_human"),
    (lambda d: d["selection"].insert(0, {"when": {"attack_type": "brute_force"}, "playbook": "PB-INCONNU"}),
     "introuvable"),
    (lambda d: d["selection"].insert(0, {"when": {"gravite": "Critique"}, "playbook": "PB-ALERT-BLOCK"}),
     "critère inconnu"),
    (lambda d: d["selection"].insert(0, {"when": {"severity": "Énorme"}, "playbook": "PB-ALERT-BLOCK"}),
     "gravité inconnue"),
    (lambda d: d.update(selection=[r for r in d["selection"] if r["when"] != {"attack_type": "privilege_abuse"}]),
     "aucune règle générale"),
])
def test_yaml_invalide_erreur_claire(mutate, message):
    data = default_data()
    mutate(data)
    with pytest.raises(PlaybookConfigError, match=message):
        PlaybookBook(data, source="playbooks.yaml")


def test_fichier_invalide_refuse_au_demarrage(tmp_path):
    bad = default_data()
    bad["playbooks"]["PB-ALERT-BLOCK"]["steps"].append({"action": "formater"})
    path = tmp_path / "playbooks.yaml"
    path.write_text(yaml.safe_dump(bad, allow_unicode=True), encoding="utf-8")
    with pytest.raises(PlaybookConfigError, match="PB-ALERT-BLOCK, étape 3 : action inconnue « formater »"):
        load_config(overrides={"paths": {"playbooks": str(path)}})


@pytest.fixture
def custom_cfg(cfg, tmp_path):
    """Un playbook et une règle ajoutés seulement dans le YAML, sans toucher au code."""
    data = default_data()
    data["playbooks"]["PB-VERROU"] = {"name": "Verrouillage du compte visé", "steps": [
        {"action": "alert"}, {"action": "block_ip"}, {"action": "report"},
        {"action": "lock_account", "target": "targeted_user", "requires_human": True},
        {"action": "notification", "recipient": "RSSI", "requires_human": True}]}
    data["selection"].insert(0, {"when": {"attack_type": "brute_force", "trigger": "R-BF-01"},
                                 "playbook": "PB-VERROU"})
    path = tmp_path / "playbooks_perso.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    out = copy.deepcopy(cfg)
    out["paths"]["playbooks"] = str(path)
    return out


def test_playbook_ajoute_par_configuration(custom_cfg):
    agent = CyberTronAgent(custom_cfg, store=Store(custom_cfg["paths"]["database"]), detector=None)
    rafale = [line(type="auth", timestamp=ts(i), user="alice", src_ip="198.51.100.9", status="failure")
              for i in range(12)]
    inc = agent.ingest_lines(rafale)[0]
    assert inc["playbook"] == "PB-VERROU" and inc["status"] == PENDING
    assert agent.store.blocked_ips()[0]["ip"] == "198.51.100.9"        # étape automatique
    assert agent.store.locked_accounts() == []                          # étape verrouillée jusqu'à l'humain
    assert (Path(custom_cfg["paths"]["reports_dir"]) / f"{inc['incident_id']}.md").exists()   # étape report
    done = agent.human_decision(inc["incident_id"], "approve", "analyste.n1", "compte visé à protéger")
    assert done["status"] == EXECUTED
    assert agent.store.locked_accounts()[0]["user"] == "alice"          # target: targeted_user
    assert agent.store.notifications()[0]["recipient"] == "RSSI"


def test_regle_non_satisfaite_garde_le_playbook_general():
    data = default_data()
    data["playbooks"]["PB-SUR"] = {"name": "Confiance très forte", "steps": ["alert", "block_ip", "report"]}
    data["selection"].insert(0, {"when": {"attack_type": "brute_force", "detector": "signature",
                                          "min_confidence": 0.9}, "playbook": "PB-SUR"})
    book = PlaybookBook(data)
    assert book.select("brute_force", "R-BF-01", "signature", "Élevé", 0.95)["id"] == "PB-SUR"
    assert book.select("brute_force", "R-BF-01", "signature", "Élevé", 0.85)["id"] == "PB-ALERT-BLOCK"
    assert book.select("brute_force", "One-Class SVM", "ml", "Élevé", 0.95)["id"] == "PB-ALERT-BLOCK"


def test_le_llm_ne_choisit_pas(cfg):
    """La décision est prise avant l'explication : le texte du LLM n'entre jamais dans le choix."""
    import inspect
    from cybertron import agent as agent_mod
    src = inspect.getsource(agent_mod.CyberTronAgent._handle)
    assert src.index("self.playbooks.match") < src.index("self.playbooks.decision") < src.index("self.explainer.explain")
