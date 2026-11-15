"""Point 9 : injection d'attaques à la demande (CLI, fichier JSONL, scénarios YAML)."""

import ipaddress
import json
from datetime import datetime, timezone

import pytest
import yaml

from cybertron.agent import CyberTronAgent
from cybertron.cli import main
from cybertron.config import load_config
from cybertron.injection import DEFAULT_FILE, ScenarioBook, ScenarioError, check_lines, inject, lab_ip
from cybertron.pipeline import train

START = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc)
EXPECTED = {   # scénario -> (type d'attaque, règle qui doit se déclencher, playbook attendu)
    "force-brute-rapide": ("brute_force", "R-BF-01", "PB-ALERT-BLOCK"),
    "succes-apres-echecs": ("brute_force", "R-BF-02", "PB-BF-COMPROMIS"),
    "sudo-hors-heures": ("privilege_abuse", "R-PA-01", "PB-QUARANTINE"),
    "ajout-groupe-admin": ("privilege_abuse", "R-PA-02", "PB-QUARANTINE"),
    "exfiltration": ("abnormal_traffic", "R-TR-01", "PB-ESCALATE"),
    "balayage-de-ports": ("abnormal_traffic", "R-TR-02", "PB-ESCALATE"),
}


def _lab_only(events):
    for e in events:
        for key in ("src_ip", "dst_ip"):
            if key in e:
                ip = ipaddress.ip_address(e[key])
                assert ip.is_private or str(ip).startswith(("192.0.2.", "198.51.100.", "203.0.113.")), e


def test_fichier_par_defaut_valide_et_complet():
    book = ScenarioBook.load(DEFAULT_FILE)
    assert set(EXPECTED) | {"force-brute-lente"} <= set(book.scenarios)
    for name in book.scenarios:
        events = book.generate(name, start=START, seed=1)
        assert events and all(e["label"] == book.scenarios[name]["attack_type"] for e in events)
        _lab_only(events)


@pytest.mark.parametrize("name", list(EXPECTED))
def test_chaque_scenario_est_detecte_par_sa_regle(cfg, name):
    attack_type, rule, playbook = EXPECTED[name]
    agent = CyberTronAgent(cfg, detector=None, explain=False)
    events = ScenarioBook.load().generate(name, start=START, seed=2)
    r = inject(agent, [json.dumps(e) for e in events], "testeur", f"scénario {name}")
    assert r["lines"] == len(events) and not r["refused"] and r["invalid"] == 0
    incs = [agent.store.get_incident(i) for i in dict.fromkeys(r["incidents"])]
    assert incs and all(i["attack_type"] == attack_type for i in incs)
    assert any(rule in i["trigger"] and i["playbook"] == playbook for i in incs), incs
    audit = agent.store.audit_records("injection")
    assert audit and audit[-1]["human_operator_id"] == "testeur" and agent.store.verify_audit()["ok"]


def test_force_brute_lente_vue_par_le_ml_pas_par_les_seuils(cfg, lab_data):
    detector = train(cfg, lab_data["train"], save=False)
    agent = CyberTronAgent(cfg, detector=detector, explain=False)
    events = ScenarioBook.load().generate("force-brute-lente", start=START, seed=3)
    assert len({e["user"] for e in events}) == len(events)          # un compte différent à chaque tentative
    gaps = [(datetime.fromisoformat(b["timestamp"].replace("Z", "+00:00"))
             - datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00"))).total_seconds()
            for a, b in zip(events, events[1:])]
    assert min(gaps) >= 100                                         # sous le seuil de R-BF-01
    r = inject(agent, [json.dumps(e) for e in events], "testeur", "lente")
    for inc in map(agent.store.get_incident, r["incidents"]):
        assert "R-BF" not in inc["trigger"]


def test_parametres_ip_compte_intensite():
    book = ScenarioBook.load()
    ev = book.generate("force-brute-rapide", ip="198.51.100.77", user="alice", intensity=2, start=START, seed=4)
    assert len(ev) == 40 and {e["src_ip"] for e in ev} == {"198.51.100.77"} and {e["user"] for e in ev} == {"alice"}
    assert len(book.generate("force-brute-rapide", intensity=0.5, start=START)) == 10
    nuit = book.generate("sudo-hors-heures", user="bob", start=START, seed=4)
    assert nuit[0]["timestamp"].startswith("2026-11-02T02:") and {e["user"] for e in nuit} == {"bob"}
    admin = book.generate("ajout-groupe-admin", user="carol", intensity=3, start=START, seed=4)
    assert any(e["command"] == "sudo usermod -aG sudo carol" for e in admin)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "172.16.0.1", "pas-une-ip"])
def test_adresses_hors_laboratoire_refusees(ip):
    with pytest.raises(ScenarioError):
        ScenarioBook.load().generate("force-brute-rapide", ip=ip)
    with pytest.raises(ScenarioError):
        lab_ip(ip)


def test_parametres_invalides_refuses():
    book = ScenarioBook.load()
    with pytest.raises(ScenarioError, match="inconnu"):
        book.generate("n-existe-pas")
    with pytest.raises(ScenarioError, match="intensité"):
        book.generate("exfiltration", intensity=50)
    with pytest.raises(ScenarioError, match="Compte"):
        book.generate("force-brute-rapide", user="alice; rm -rf /")


@pytest.mark.parametrize("bad, message", [
    ({}, "scenarios"),
    ({"scenarios": {"x": {"attack_type": "brute_force", "generator": "ddos"}}}, "générateur inconnu"),
    ({"scenarios": {"x": {"attack_type": "ransomware", "generator": "auth_failures"}}}, "attack_type"),
    ({"scenarios": {"x": {"attack_type": "brute_force", "generator": "auth_failures", "params": {"vitesse": 3}}}},
     "paramètre inconnu"),
    ({"scenarios": {"x": {"attack_type": "brute_force", "generator": "auth_failures", "params": {"count": 0}}}}, "count"),
    ({"scenarios": {"x": {"attack_type": "abnormal_traffic", "generator": "network_flows",
                          "params": {"destination": "internet"}}}}, "destination"),
    ({"scenarios": {"x": {"attack_type": "privilege_abuse", "generator": "privilege_commands",
                          "params": {"hour": 25}}}}, "hour"),
])
def test_yaml_invalide_message_clair(bad, message):
    with pytest.raises(ScenarioError, match=message):
        ScenarioBook(bad)


def test_scenario_ajoute_sans_code(tmp_path, cfg):
    data = yaml.safe_load(DEFAULT_FILE.read_text(encoding="utf-8"))
    data["scenarios"]["spray-root"] = {"label": "Pulvérisation sur root", "attack_type": "brute_force",
                                       "generator": "auth_failures", "params": {"count": 12, "interval": [1, 2]}}
    path = tmp_path / "scenarios.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    events = ScenarioBook.load(path).generate("spray-root", user="root", start=START)
    agent = CyberTronAgent(cfg, detector=None, explain=False)
    r = inject(agent, [json.dumps(e) for e in events], "testeur", "spray-root")
    assert r["incidents"] and agent.store.get_incident(r["incidents"][0])["entity"] == events[0]["src_ip"]
    assert load_config(overrides={"paths": {"scenarios": str(path)}})["paths"]["scenarios"] == str(path)
    path.write_text("scenarios: {x: {generator: ddos}}", encoding="utf-8")
    with pytest.raises(ScenarioError):
        load_config(overrides={"paths": {"scenarios": str(path)}})


def test_fichier_jsonl_personnalise_filtre_les_adresses():
    ok = json.dumps({"type": "auth", "timestamp": "2026-11-02T10:00:00Z", "user": "a", "src_ip": "198.51.100.9",
                     "status": "failure"})
    bad = json.dumps({"type": "auth", "timestamp": "2026-11-02T10:00:00Z", "user": "a", "src_ip": "8.8.4.4",
                      "status": "failure"})
    kept, refused = check_lines([ok, bad, "pas du json", ""])
    assert kept == [ok, "pas du json"] and len(refused) == 1 and "ligne 2" in refused[0]


def _cli_cfg(tmp_path):
    cfgfile = tmp_path / "settings.yaml"
    from cybertron.config import DEFAULT_CONFIG
    data = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    data["paths"].update({"data_dir": str(tmp_path), "database": str(tmp_path / "t.db"),
                          "audit_jsonl": str(tmp_path / "audit.jsonl"), "models_dir": str(tmp_path / "models"),
                          "reports_dir": str(tmp_path / "reports"), "analysts": str(tmp_path / "analysts.json")})
    data["llm"] = {**data.get("llm", {}), "url": "http://127.0.0.1:9", "timeout_seconds": 1}
    cfgfile.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return str(cfgfile)


def test_commande_inject(tmp_path, capsys):
    conf = _cli_cfg(tmp_path)
    assert main(["--config", conf, "inject", "--liste"]) == 0
    assert "balayage-de-ports" in capsys.readouterr().out
    assert main(["--config", conf, "inject", "succes-apres-echecs", "--ip", "198.51.100.42", "--user", "emma",
                 "--no-llm", "--graine", "1"]) == 0
    out = capsys.readouterr().out
    assert "9 événement(s)" in out and "198.51.100.42" in out and "PB-BF-COMPROMIS" in out
    assert main(["--config", conf, "inject", "exfiltration", "--ip", "8.8.8.8"]) == 2
    assert "refusée" in capsys.readouterr().out
    sortie = tmp_path / "scan.jsonl"
    assert main(["--config", conf, "inject", "balayage-de-ports", "--intensite", "0.5", "--sortie", str(sortie)]) == 0
    assert len(sortie.read_text(encoding="utf-8").splitlines()) == 60
    assert main(["--config", conf, "inject", "--fichier", str(sortie), "--no-llm"]) == 0
    assert "60 événement(s) envoyés" in capsys.readouterr().out
    assert main(["--config", conf, "verify-audit"]) == 0


def test_panneau_du_tableau_de_bord_reserve_a_l_analyste(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest

    from cybertron import auth
    conf = _cli_cfg(tmp_path)
    monkeypatch.setenv("CYBERTRON_CONFIG", conf)
    auth.add_analyst(load_config(conf), "analyste.test", "Labo-Test-2026!")
    at = AppTest.from_file(str(DEFAULT_FILE.parent.parent / "dashboard" / "app.py"), default_timeout=120)
    at.run()
    assert not at.exception
    assert not [s for s in at.sidebar.selectbox if s.label == "Scénario"]       # invisible sans connexion
    at.sidebar.text_input[0].input("analyste.test")
    at.sidebar.text_input[1].input("Labo-Test-2026!")
    at.sidebar.button[0].click().run()
    assert at.session_state["analyst"] == "analyste.test"
    [s for s in at.sidebar.selectbox if s.label == "Scénario"][0].select("exfiltration")
    fields = {t.label: t for t in at.sidebar.text_input}
    fields["IP source (facultatif)"].input("8.8.8.8")
    [b for b in at.sidebar.button if b.label == "Injecter"][0].click().run()
    assert any("refusée" in e.value for e in at.sidebar.error)
    fields = {t.label: t for t in at.sidebar.text_input}
    fields["IP source (facultatif)"].input("10.0.1.15")
    [b for b in at.sidebar.button if b.label == "Injecter"][0].click().run()
    assert not at.exception
    assert any("8 événement(s) injecté(s), 1 incident(s)" in m.value for m in at.sidebar.markdown)
    from cybertron.store import Store
    cfg = load_config(conf)
    store = Store(cfg["paths"]["database"])
    rec = store.audit_records("injection")
    assert rec and rec[-1]["human_operator_id"] == "analyste.test"
    assert store.list_incidents()[0]["entity"] == "10.0.1.15"
