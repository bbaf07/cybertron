"""Améliorations de Momo : journaux HTTP Apache/DVWA, signatures web, matrice de décision graduée,
explication de secours, ML HTTP et playbooks de blocage (simulé et réel, commandes simulées)."""

from datetime import timezone
from pathlib import Path
from urllib.parse import quote

import pytest

from cybertron.connector import apache_record, apache_records, syslog_records
from cybertron.features import FeatureEngine
from cybertron.parser import ParseError, parse_record
from cybertron.signatures import SignatureEngine

FIX = Path(__file__).parent / "fixtures"
UTC = timezone.utc
ATT, ADMIN = "192.168.20.10", "192.168.20.50"


def apache(path, ip=ATT, sec=0, status=200, method="GET", ua="Mozilla/5.0"):
    m, s = divmod(sec, 60)
    h, m = divmod(m, 60)
    return (f'{ip} - - [28/Nov/2026:{10 + h:02d}:{m:02d}:{s:02d} +0100] "{method} {path} HTTP/1.1" {status} 512 '
            f'"-" "{ua}"')


def distant(path, **kw):
    """Ligne Apache relayée par rsyslog dans /var/log/cybertron/distant.log."""
    return "2026-11-28T10:00:00+01:00 dvwa apache-access: " + apache(path, **kw)


def web_features(lines, cfg=None):
    from cybertron.features import engine_from_config
    eng = engine_from_config(cfg) if cfg else FeatureEngine()
    out = []
    for ln in lines:
        rec = apache_record(ln)
        ev = parse_record(rec)
        out.append(eng.compute(ev))
    return out


# --------------------------------------------------------------------------- parseur HTTP
def test_apache_combined_brut_et_relaye_par_rsyslog():
    r = apache_record(apache("/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit", sec=5))
    assert r["type"] == "http" and r["src_ip"] == ATT and r["method"] == "GET" and r["status"] == 200
    assert r["timestamp"] == "2026-11-28T09:00:05.000Z"          # +0100 converti en UTC
    assert r["path"] == "/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit"
    s = syslog_records(distant("/dvwa/index.php"), tz=UTC)
    assert len(s) == 1 and s[0]["type"] == "http" and s[0]["host"] == "dvwa" and s[0]["syslog_tag"] == "apache-access"
    ev = parse_record(s[0])
    assert ev.type == "http" and ev.fields["bytes"] == 512


def test_apache_vhost_et_taille_tiret():
    r = apache_record('dvwa.lab:80 192.168.20.10 - - [28/Nov/2026:10:00:00 +0100] "POST /dvwa/login.php HTTP/1.1" 302 -')
    assert r["vhost"] == "dvwa.lab" and r["bytes"] == 0 and r["method"] == "POST"


def test_apache_ligne_illisible_rejetee_sans_arret():
    with pytest.raises(ParseError):
        apache_records("ceci n'est pas une ligne apache")
    assert apache_records("   ") is None
    with pytest.raises(ParseError):
        parse_record({"type": "http", "timestamp": "2026-11-28T10:00:00Z", "src_ip": "pas-une-ip", "method": "GET",
                      "path": "/", "status": 200})


def test_connecteur_lit_la_fixture_dvwa(tmp_path):
    from cybertron.config import load_config
    from cybertron.connector import RealLogConnector
    cfg = load_config(overrides={"paths": {"data_dir": str(tmp_path)}, "connector": {
        "enabled": True, "sources": {"auth": {"enabled": False, "path": "x"},
                                     "distant": {"type": "syslog", "path": str(FIX / "dvwa_distant.log"),
                                                 "enabled": True}}}})
    conn = RealLogConnector(cfg)
    recs = conn.read_all()
    assert len(recs) == 22 and all(r["type"] == "http" for r in recs)
    st = conn.status()["sources"][0]
    assert st["ignored"] == 1 and st["rejected"] == 0                 # la ligne CRON est ignorée


# --------------------------------------------------------------------------- signatures
def detections(path, n=1, **kw):
    feats = web_features([apache(path, sec=i, **kw) for i in range(n)])
    return SignatureEngine({"signatures": {}}).evaluate("http", feats[-1])


@pytest.mark.parametrize("payload", [
    "1%27+OR+%271%27%3D%271", "1' or 1=1-- -", "1 UNION SELECT user, password FROM users#",
    "1%27%20union%20all%20select%20null,version()--", "admin%27--", "1' AND SLEEP(5)#",
    "%2527%20or%201%3D1", "1' and extractvalue(1,concat(0x7e,@@version))#",
])
def test_sqli_detectee(payload):
    d = detections(f"/dvwa/vulnerabilities/sqli/?id={quote(payload, safe='%')}&Submit=Submit")
    assert [x.trigger for x in d] == ["R-WEB-SQLI"] and d[0].attack_type == "sql_injection"
    assert d[0].key_vars["endpoint"]["value"] == "/dvwa/vulnerabilities/sqli/"


@pytest.mark.parametrize("payload", [
    "%3Cscript%3Ealert(1)%3C/script%3E", "<img src=x onerror=alert(document.cookie)>",
    "%3Csvg%2Fonload%3Dalert%281%29%3E", "<a href=\"javascript:alert(1)\">x</a>", "<ScRiPt>prompt(1)</sCrIpT>",
])
def test_xss_reflechi_detecte(payload):
    d = detections(f"/dvwa/vulnerabilities/xss_r/?name={quote(payload, safe='%')}")
    assert d and d[0].trigger == "R-WEB-XSS" and d[0].attack_type == "xss_reflected"


@pytest.mark.parametrize("query", [
    "name=O%27Brien", "name=select+a+product", "name=a+%3C+b+et+c+%3E+d", "id=3&Submit=Submit",
    "q=union+des+consommateurs", "q=l%27or+et+l%27argent", "q=from+paris+to+lyon", "page=include.php",
    "comment=j%27aime+le+select+de+la+page", "name=x%3Dy+and+z",
])
def test_requetes_normales_sans_faux_positif(query):
    assert detections(f"/dvwa/vulnerabilities/xss_r/?{query}") == []


def test_force_brute_page_connexion():
    url = "/dvwa/vulnerabilities/brute/?username=admin&password=p{}&Login=Login"
    feats = web_features([apache(url.format(i), sec=i * 2) for i in range(12)])
    eng = SignatureEngine({"signatures": {}})
    assert eng.evaluate("http", feats[8]) == []                       # 9 tentatives : sous le seuil (10)
    d = eng.evaluate("http", feats[9])
    assert d[0].trigger == "R-WEB-BF" and d[0].attack_type == "brute_force" and d[0].key_vars["user"]["value"] == "admin"
    # formulaire principal de DVWA (POST /login.php, réponse 302)
    post = web_features([apache("/dvwa/login.php", sec=i, method="POST", status=302) for i in range(10)])
    assert eng.evaluate("http", post[-1])[0].trigger == "R-WEB-BF"


def test_navigation_normale_et_connexions_espacees_sans_alerte():
    pages = ["/dvwa/index.php", "/dvwa/vulnerabilities/sqli/?id=2&Submit=Submit", "/dvwa/dvwa/css/main.css"]
    feats = web_features([apache(pages[i % 3], sec=i * 3) for i in range(40)]
                         + [apache("/dvwa/login.php", method="POST", status=302, sec=200 + i * 90) for i in range(5)])
    eng = SignatureEngine({"signatures": {}})
    assert all(eng.evaluate("http", f) == [] for f in feats)


def test_signatures_web_desactivables():
    eng = SignatureEngine({"signatures": {"R-WEB-SQLI": {"enabled": False}}})
    f = web_features([apache("/dvwa/vulnerabilities/sqli/?id=1%27+or+1=1--")])[0]
    assert eng.evaluate("http", f) == []


def test_variables_http_scan_et_lfi():
    scan = web_features([apache(f"/dvwa/{w}.php", sec=i, status=404) for i, w in
                         enumerate(["admin", "backup", "config", "db", "old", "test", "phpinfo", "shell"])])[-1]
    assert scan["not_found_60s"] == 8 and scan["distinct_paths_60s"] == 8 and scan["error_ratio_60s"] == 1.0
    lfi = web_features([apache("/dvwa/vulnerabilities/fi/?page=..%2F..%2F..%2F..%2Fetc%2Fpasswd")])[0]
    assert lfi["traversal_depth"] == 4 and lfi["endpoint"] == "/dvwa/vulnerabilities/fi/"


# --------------------------------------------------------------------------- matrice de décision graduée
from types import SimpleNamespace  # noqa: E402

from cybertron.agent import CyberTronAgent  # noqa: E402
from cybertron.config import load_config  # noqa: E402
from cybertron.playbooks import AUTO_EXECUTED, EXECUTED, PENDING, PlaybookBook, severity  # noqa: E402
from cybertron.store import Store  # noqa: E402


@pytest.mark.parametrize("attack,trigger,detector,conf,impact,etype,pb,mode", [
    ("sql_injection", "R-WEB-SQLI", "signature", 0.97, False, "ip", "PB-WEB-BLOCK", "automatique"),
    ("xss_reflected", "R-WEB-XSS", "signature", 0.95, False, "ip", "PB-WEB-BLOCK", "automatique"),
    ("brute_force", "R-WEB-BF", "signature", 0.92, False, "ip", "PB-WEB-BLOCK", "automatique"),
    ("web_anomaly", "One-Class SVM", "ml", 0.95, False, "ip", "PB-WEB-BLOCK", "automatique"),
    ("web_anomaly", "One-Class SVM", "ml", 0.72, False, "ip", "PB-WEB-VALIDATION", "validation humaine"),
    ("sql_injection", "R-WEB-SQLI", "signature", 0.97, True, "ip", "PB-IMPACT-VALIDATION", "validation humaine"),
    ("privilege_abuse", "R-PA-02", "signature", 0.95, True, "user", "PB-QUARANTINE", "validation humaine"),
])
def test_matrice_de_decision(attack, trigger, detector, conf, impact, etype, pb, mode):
    book = PlaybookBook.load()
    chosen, rule = book.match(attack, trigger, detector, severity(attack, trigger, conf), conf, etype, impact)
    got_mode, reason = book.decision(chosen, rule, risk=round(conf * 100), entity="192.168.20.10",
                                     confidence=conf, trigger=trigger, severity="?")
    assert chosen["id"] == pb and got_mode == mode and reason and "{" not in reason
    if attack == "web_anomaly":
        assert f"{round(conf * 100)}/100" in reason


def test_raison_par_defaut_et_gabarit_casse():
    pb = {"requires_human": False}
    assert PlaybookBook.decision(pb, None)[1].startswith("aucune étape")
    assert PlaybookBook.decision({"requires_human": True}, {"reason": "score {risk"})[1] == "score {risk"
    assert PlaybookBook.decision(pb, {"reason": "champ {inconnu}"})[1] == "champ ?"


def test_regle_high_impact_invalide_refusee():
    from cybertron.playbooks import PlaybookConfigError
    data = {"playbooks": {"P": {"steps": ["alert"]}},
            "selection": [{"when": {"high_impact": "oui"}, "playbook": "P"}]}
    with pytest.raises(PlaybookConfigError, match="high_impact"):
        PlaybookBook(data)


def events_from_fixture():
    recs = [r for ln in (FIX / "dvwa_distant.log").read_text(encoding="utf-8").splitlines()
            for r in (syslog_records(ln, tz=UTC) or [])]
    return sorted((parse_record(r) for r in recs), key=lambda e: e.ts)


def make_agent(c, run=None):
    agent = CyberTronAgent(c, store=Store(c["paths"]["database"], c["paths"]["audit_jsonl"]), detector=None,
                           explain=False)
    if run is not None:
        agent.responder._run, agent.responder._which = run, (lambda name: None)
    return agent


def test_trois_attaques_dvwa_bloquees_automatiquement_en_simulation(cfg):
    agent = make_agent(cfg)
    created = agent.process_stream(events_from_fixture())
    by_type = {i["attack_type"]: i for i in created}
    assert set(by_type) == {"sql_injection", "xss_reflected", "brute_force"}
    for inc in created:
        assert inc["entity"] == ATT and inc["status"] == AUTO_EXECUTED and inc["playbook"] == "PB-WEB-BLOCK"
        assert inc["decision_mode"] == "automatique" and "immédiat" in inc["decision_reason"]
    assert "bloquée (simulation)" in by_type["sql_injection"]["action_taken"]
    assert by_type["sql_injection"]["severity"] == "Critique"
    assert [b["ip"] for b in agent.store.blocked_ips()] == [ATT]          # l'administrateur n'est jamais bloqué
    det = agent.store.audit_records("detection")
    assert len(det) == 3 and all(r["detection_metadata"]["decision_mode"] == "automatique" for r in det)
    assert all("décision automatique" in r["comment"] for r in det)
    assert agent.store.verify_audit()["ok"]
    stored = agent.store.get_incident(by_type["sql_injection"]["incident_id"])
    assert stored["decision_reason"] == by_type["sql_injection"]["decision_reason"]


def test_sous_reseau_sensible_validation_humaine_puis_blocage(tmp_path):
    c = load_config(overrides={
        "paths": {"data_dir": str(tmp_path), "database": str(tmp_path / "t.db"),
                  "audit_jsonl": str(tmp_path / "a.jsonl"), "models_dir": str(tmp_path / "m")},
        "llm": {"enabled": False}, "decision": {"high_impact": {"networks": ["192.168.20.0/28"]}}})
    agent = make_agent(c)
    inc = agent.process_stream(events_from_fixture())[0]
    assert inc["status"] == PENDING and inc["playbook"] == "PB-IMPACT-VALIDATION"
    assert inc["decision_mode"] == "validation humaine" and "sous-réseau sensible" in inc["decision_reason"]
    assert agent.store.blocked_ips() == []                                # rien n'est bloqué avant la décision
    done = agent.human_decision(inc["incident_id"], "approve", "momo", "attaque confirmée")
    assert done["status"] == EXECUTED and [b["ip"] for b in agent.store.blocked_ips()] == [ATT]


def test_ancienne_base_migree(tmp_path):
    import sqlite3
    db = tmp_path / "ancienne.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE incidents (incident_id TEXT PRIMARY KEY, detected_at TEXT NOT NULL, "
                "updated_at TEXT NOT NULL, attack_type TEXT NOT NULL, entity TEXT NOT NULL, status TEXT NOT NULL)")
    con.commit()
    con.close()
    store = Store(str(db))
    cols = {r[1] for r in store.conn.execute("PRAGMA table_info(incidents)")}
    assert {"decision_mode", "decision_reason"} <= cols


# --------------------------------------------------------------------------- playbook réel vers VM3 (commandes simulées)
class FakeRun:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="", stderr="")


def vm3_cfg(tmp_path, dry_run=False):
    return load_config(overrides={
        "paths": {"data_dir": str(tmp_path), "database": str(tmp_path / "t.db"),
                  "audit_jsonl": str(tmp_path / "a.jsonl"), "models_dir": str(tmp_path / "m")},
        "llm": {"enabled": False},
        "lab": {"networks": ["192.168.20.0/24"]},
        "response": {"mode": "real", "dry_run": dry_run, "firewall": "nftables",
                     "target": {"host": "192.168.20.2", "user": "cybertron", "key_path": "/home/cybertron/.ssh/vm3"},
                     "whitelist": {"ips": ["192.168.20.1", ADMIN], "users": ["root"]}}})


def test_blocage_reel_sur_vm3_par_ssh(tmp_path):
    run = FakeRun()
    agent = make_agent(vm3_cfg(tmp_path), run)
    created = agent.process_stream(events_from_fixture())
    assert len(run.calls) == 1                                            # ensuite : IP déjà bloquée
    argv = run.calls[0]
    assert argv[:3] == ["ssh", "-i", "/home/cybertron/.ssh/vm3"] and "cybertron@192.168.20.2" in argv
    assert "nft add element inet cybertron bloques4" in argv[-1] and ATT in argv[-1]
    assert "(réel, nftables)" in created[0]["action_taken"]
    act = agent.store.real_actions()[0]
    assert act["status"] == "executed" and act["target"] == ATT and act["host"] == "192.168.20.2"
    agent.rollback_action(act["action_id"], "momo")                      # annulation : déblocage tracé
    assert "nft delete element" in run.calls[-1][-1]


def test_ip_admin_en_liste_blanche_jamais_bloquee(tmp_path):
    run = FakeRun()
    agent = make_agent(vm3_cfg(tmp_path), run)
    line = distant("/dvwa/vulnerabilities/sqli/?id=1%27+or+1%3D1--+-", ip=ADMIN)
    inc = agent.process_stream([parse_record(syslog_records(line, tz=UTC)[0])])[0]
    assert inc["attack_type"] == "sql_injection" and run.calls == []
    assert "action refusée" in inc["action_taken"] and "liste blanche" in inc["action_taken"]


# --------------------------------------------------------------------------- explication de secours
import time  # noqa: E402

from cybertron.explainer import Explainer  # noqa: E402


def sqli_incident(c):
    agent = CyberTronAgent(c, store=Store(":memory:"), detector=None, explain=True)
    line = distant("/dvwa/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit", sec=40)
    return agent, agent.process_stream([parse_record(syslog_records(line, tz=UTC)[0])])[0]


def assert_explication_complete(text):
    for piece in (ATT, "/dvwa/vulnerabilities/sqli/", "2026-11-28 à 09:00:40 UTC", "injection SQL",
                  "base de données", "R-WEB-SQLI", "bloquée", "décision automatique", "1' OR '1'='1"):
        assert piece in text, piece


def test_secours_no_llm_explication_pedagogique_et_contextualisee(cfg):
    cfg["llm"]["enabled"] = False                                        # équivalent de --no-llm
    _, inc = sqli_incident(cfg)
    assert inc["explanation_mode"] == "fallback:désactivé"
    assert_explication_complete(inc["explanation"])


def test_secours_service_llm_arrete(cfg):
    _, inc = sqli_incident(cfg)                                          # cfg : LLM sur un port fermé
    # Linux : refus immédiat (indisponible) ; Windows : la connexion refusée dépasse le délai (délai)
    assert inc["explanation_mode"] in ("fallback:indisponible", "fallback:délai")
    assert_explication_complete(inc["explanation"])


def test_secours_llm_lent_timeout_strict(cfg, monkeypatch):
    def slow(self, prompt, box):
        time.sleep(1.0)
        box["text"] = "trop tard"
        self._busy.release()
    monkeypatch.setattr(Explainer, "_generate", slow)
    cfg["llm"]["timeout_seconds"] = 0.3
    start = time.monotonic()
    _, inc = sqli_incident(cfg)
    assert inc["explanation_mode"] == "fallback:délai" and time.monotonic() - start < 0.9
    assert_explication_complete(inc["explanation"])


def test_secours_erreur_imprevue_et_reponse_vide(cfg, monkeypatch):
    monkeypatch.setattr(Explainer, "_explain", lambda self, p, b: (_ for _ in ()).throw(RuntimeError("panne")))
    _, inc = sqli_incident(cfg)
    assert inc["explanation_mode"] == "fallback:erreur" and inc["explanation"].strip()
    monkeypatch.setattr(Explainer, "_explain", lambda self, p, b: ("   ", "llm", {}))
    _, inc = sqli_incident(cfg)
    assert inc["explanation_mode"] == "fallback:rejetée" and ATT in inc["explanation"]


def test_phrases_configurables_et_modele_casse(cfg):
    cfg["llm"]["enabled"] = False
    cfg["explanations"] = {"sql_injection": {"danger": "la table users de DVWA est lisible"}}
    _, inc = sqli_incident(cfg)
    assert "la table users de DVWA est lisible" in inc["explanation"]
    cfg["explanations"] = {"sql_injection": {"danger": "accolade {cassee"}}
    _, inc = sqli_incident(cfg)
    assert inc["explanation"].strip() and ATT in inc["explanation"]   # jamais de plantage ni de texte vide


@pytest.mark.parametrize("category", ["sql_injection", "xss_reflected", "brute_force", "web_anomaly", "inconnue"])
def test_secours_par_type_sans_chiffre_invente(cfg, category):
    ex = Explainer(cfg)
    p = {"type_attaque": category, "categorie": category, "entite": ATT, "declencheur": "règle de signature X",
         "confiance": 0.9, "variables": [], "playbook": "PB", "action": "IP bloquée", "endpoint": "/dvwa/login.php"}
    text = ex.fallback(p)
    assert text.count(". ") + 1 <= 3 and ex.validate(text, p)[0]


def test_essai_a_blanc_aucune_commande(tmp_path):
    run = FakeRun()
    agent = make_agent(vm3_cfg(tmp_path, dry_run=True), run)
    created = agent.process_stream(events_from_fixture())
    assert run.calls == [] and "essai à blanc" in created[0]["action_taken"]
