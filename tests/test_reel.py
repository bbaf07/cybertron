"""Point 10 : connecteur de journaux réels, réponses réelles (essai à blanc, liste blanche, annulation),
entraînement sur journaux réels et affichage dans le tableau de bord."""

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from cybertron.agent import CyberTronAgent
from cybertron.cli import main
from cybertron.config import LabSafetyError, load_config
from cybertron.connector import RealLogConnector, ZeekState, read_status, syslog_records, zeek_records
from cybertron.parser import ParseError, parse_record
from cybertron.playbooks import EXECUTED, PENDING
from cybertron.response import ResponseExecutor
from cybertron.store import Store

FIX = Path(__file__).parent / "fixtures"
UTC = timezone.utc
NOW = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)


# --------------------------------------------------------------------------- parseurs
def rec(line):
    return syslog_records(line, tz=UTC, now=NOW)


def test_sshd_echecs_succes_et_repetitions():
    r = rec("Nov 15 10:00:01 victime sshd[1]: Failed password for invalid user admin from 10.10.10.66 port 5 ssh2")
    assert r == [{"timestamp": "2026-11-15T10:00:01.000Z", "host": "victime", "origin": "réel", "program": "sshd",
                  "type": "auth", "user": "admin", "src_ip": "10.10.10.66", "status": "failure"}]
    r = rec("Nov 15 10:00:05 victime sshd[1]: message repeated 4 times: [ Failed password for root from "
            "10.10.10.66 port 9 ssh2]")
    assert len(r) == 4 and all(x["status"] == "failure" and x["user"] == "root" for x in r)
    r = rec("Nov 15 10:00:20 victime sshd[2]: Accepted publickey for alice from 10.10.10.66 port 7 ssh2: RSA SHA256:x")
    assert r[0]["status"] == "success" and r[0]["user"] == "alice"
    assert rec("Nov 15 10:00:21 victime sshd[2]: pam_unix(sshd:session): session opened for user alice") is None
    assert rec("Nov 15 10:01:00 victime CRON[3]: pam_unix(cron:session): session opened for user root") is None


def test_sudo_et_su_accordes_ou_refuses():
    ok = rec("Nov 15 10:02:10 victime sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
             "COMMAND=/usr/bin/cat /etc/shadow")[0]
    assert (ok["type"], ok["user"], ok["granted"], ok["required_level"], ok["command"]) == \
        ("privilege", "alice", True, "root", "sudo /usr/bin/cat /etc/shadow")
    ko = rec("Nov 15 10:02:30 victime sudo:      bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; "
             "USER=root ; COMMAND=/usr/sbin/visudo")[0]
    assert ko["granted"] is False and ko["command"] == "sudo /usr/sbin/visudo"
    other = rec("Nov 15 10:02:31 victime sudo: carol : TTY=pts/2 ; PWD=/ ; USER=www-data ; COMMAND=/bin/ls")[0]
    assert other["required_level"] == "admin"
    su = rec("Nov 15 10:03:00 victime su: (to root) alice on pts/0")[0]
    assert (su["command"], su["granted"], su["required_level"]) == ("su root", True, "root")
    su_ko = rec("Nov 15 10:03:05 victime su[14]: FAILED SU (to root) bob on pts/1")[0]
    assert su_ko["granted"] is False and su_ko["user"] == "bob"


def test_formats_rsyslog_iso_et_rfc5424():
    r = rec("2026-11-15T10:04:00.123456+01:00 victime sshd-session[15]: Failed publickey for carol from "
            "10.10.10.67 port 4 ssh2")[0]
    assert r["timestamp"] == "2026-11-15T09:04:00.123Z" and r["status"] == "failure"
    r = rec("<38>1 2026-11-15T09:05:00Z victime sshd 1600 - - Accepted publickey for carol from 10.10.10.67 port 4 ssh2")[0]
    assert r["timestamp"] == "2026-11-15T09:05:00.000Z" and r["status"] == "success" and r["host"] == "victime"
    r = rec("<86>Nov 15 10:00:01 victime sshd[1]: Failed password for bob from 10.10.10.66 port 5 ssh2")[0]
    assert r["user"] == "bob"
    with pytest.raises(ParseError):
        rec("ceci n'est pas une ligne syslog")


def test_annee_precedente_pour_un_journal_de_decembre_lu_en_janvier():
    r = syslog_records("Dec 31 23:59:00 h sshd[1]: Failed password for a from 10.0.0.9 port 1 ssh2", tz=UTC,
                       now=datetime(2027, 1, 1, 0, 5, tzinfo=UTC))[0]
    assert r["timestamp"].startswith("2026-12-31")


def test_enregistrements_valides_par_le_parseur_du_pipeline():
    for line in (FIX / "auth.log").read_text(encoding="utf-8").splitlines()[:-1]:
        for r in rec(line) or []:
            ev = parse_record(r)
            assert ev.type in ("auth", "privilege") and ev.raw["origin"] == "réel"


def test_zeek_tsv_avec_entetes_et_valeurs_absentes():
    state = ZeekState()
    out, rejected = [], 0
    for line in (FIX / "conn.log").read_text(encoding="utf-8").splitlines():
        try:
            out.extend(zeek_records(line, state) or [])
        except ParseError:
            rejected += 1
    assert rejected == 1 and len(out) == 3
    assert out[0] == {**out[0], "type": "network", "src_ip": "10.10.10.66", "dst_ip": "10.10.10.20", "dst_port": 22,
                      "bytes_out": 2048, "bytes_in": 4096, "requests": 1, "protocol": "tcp",
                      "timestamp": "2025-11-15T09:00:00.123Z"}
    assert out[1]["bytes_out"] == 0 and out[1]["conn_state"] == "S0"       # « - » : valeur absente
    assert out[2]["bytes_out"] == 15000000
    for r in out:
        assert parse_record(r).type == "network"


def test_zeek_json():
    lines = (FIX / "conn.json.log").read_text(encoding="utf-8").splitlines()
    a = zeek_records(lines[0])[0]
    assert (a["dst_port"], a["bytes_out"], a["src_ip"]) == (3306, 120, "10.10.10.66")
    b = zeek_records(lines[1])[0]
    assert b["timestamp"] == "2026-11-15T10:01:41.250Z" and b["src_ip"] == "fd00::66" and b["bytes_out"] == 0
    with pytest.raises(ParseError):
        zeek_records(lines[2])


# --------------------------------------------------------------------------- connecteur
def _conn_cfg(cfg, tmp_path, **sources):
    cfg = dict(cfg)
    cfg["connector"] = {"enabled": True, "timezone": "UTC", "year": 2026, "poll_seconds": 0, "sources": sources}
    return cfg


def test_lecture_complete_et_compteurs(cfg, tmp_path):
    c = _conn_cfg(cfg, tmp_path, auth={"type": "auth_log", "path": str(FIX / "auth.log")},
                  zeek={"type": "zeek_conn", "path": str(FIX / "conn.log")},
                  off={"type": "syslog", "path": str(tmp_path / "absent.log"), "enabled": False})
    conn = RealLogConnector(c)
    records = conn.read_all()
    st = {s["name"]: s for s in conn.status()["sources"]}
    assert st["auth"]["events"] == 14 and st["auth"]["rejected"] == 1 and st["auth"]["ignored"] == 3
    assert st["zeek"]["events"] == 3 and st["zeek"]["rejected"] == 1
    assert st["off"]["enabled"] is False
    assert [r["timestamp"] for r in records] == sorted(r["timestamp"] for r in records)
    events = conn.to_events(records)
    assert len(events) == 17 and conn.stats.rejected == 0
    assert read_status(c)["sources"][0]["name"] == "auth"


def test_suivi_en_continu_lignes_ajoutees_et_rotation(cfg, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Nov 15 10:00:01 v sshd[1]: Failed password for root from 10.0.0.66 port 1 ssh2\n", encoding="utf-8")
    conn = RealLogConnector(_conn_cfg(cfg, tmp_path, auth={"type": "auth_log", "path": str(log)}), from_start=False)
    assert conn.poll_once() == []                                   # lignes existantes ignorées (--depuis-fin)
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("Nov 15 10:00:02 v sshd[1]: Failed password for root from 10.0.0.66 port 2 ssh2\nNov 15 10:00:03 v ss")
    assert len(conn.poll_once()) == 1                               # ligne incomplète gardée pour plus tard
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("hd[1]: Accepted password for root from 10.0.0.66 port 3 ssh2\n")
    assert conn.poll_once()[0]["status"] == "success"
    log.unlink()                                                    # rotation : nouveau fichier
    log.write_text("Nov 15 10:05:00 v sshd[1]: Failed password for bob from 10.0.0.67 port 1 ssh2\n", encoding="utf-8")
    assert conn.poll_once()[0]["user"] == "bob"
    batches = list(conn.follow(max_polls=2, sleep=lambda s: None))
    assert batches == [] and read_status(conn.cfg)["mode"] == "arrêté"


def test_force_brute_reelle_detectee_de_bout_en_bout(cfg, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("".join(f"Nov 15 10:00:{i:02d} victime sshd[9]: Failed password for root from 10.10.10.66 "
                           f"port {4000 + i} ssh2\n" for i in range(8)), encoding="utf-8")
    c = _conn_cfg(cfg, tmp_path, auth={"type": "auth_log", "path": str(log)})
    agent = CyberTronAgent(c, detector=None, explain=False)
    conn = RealLogConnector(c)
    created = agent.process_stream(conn.to_events(conn.read_all()))
    assert created[0]["entity"] == "10.10.10.66" and created[0]["trigger"] == "R-BF-01"
    assert "(simulation)" in created[0]["action_taken"]            # mode simulé par défaut


# --------------------------------------------------------------------------- réponses réelles
class FakeRun:
    def __init__(self, returncode=0, exc=None):
        self.calls, self.returncode, self.exc = [], returncode, exc

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if self.exc:
            raise self.exc
        return SimpleNamespace(returncode=self.returncode, stdout="", stderr="erreur" if self.returncode else "")


def real_cfg(cfg, **response):
    out = dict(cfg)
    base = {"mode": "real", "dry_run": False, "firewall": "nftables", "timeout_seconds": 7,
            "whitelist": {"ips": ["10.10.10.1", "10.10.10.200/32"], "users": ["root", "labadmin"]}}
    for k, v in response.items():
        base[k] = {**base.get(k, {}), **v} if isinstance(v, dict) else v
    out["response"] = base
    return out


def executor(cfg, run=None, **response):
    c = real_cfg(cfg, **response)
    store = Store(c["paths"]["database"], c["paths"]["audit_jsonl"])
    return ResponseExecutor(c, store, run=run or FakeRun(), which=lambda name: None), store


def test_nftables_commandes_exactes_en_local(cfg):
    run = FakeRun()
    ex, store = executor(cfg, run)
    act = ex.block_ip("10.10.10.66", "INC-1", "agent")
    assert act["status"] == "executed" and "(réel, nftables)" in act["text"]
    argv, kw = run.calls[0]
    assert argv[:2] == ["sh", "-c"] and kw["timeout"] == 7 and kw["check"] is False
    assert argv[2] == (
        "nft add table inet cybertron && "
        "nft add set inet cybertron bloques4 '{' type ipv4_addr ';' '}' && "
        "nft add set inet cybertron bloques6 '{' type ipv6_addr ';' '}' && "
        "nft add chain inet cybertron entree '{' type filter hook input priority -10 ';' policy accept ';' '}' && "
        "nft flush chain inet cybertron entree && "
        "nft add rule inet cybertron entree ip saddr @bloques4 drop && "
        "nft add rule inet cybertron entree ip6 saddr @bloques6 drop && "
        "nft add chain inet cybertron transit '{' type filter hook forward priority -10 ';' policy accept ';' '}' && "
        "nft flush chain inet cybertron transit && "
        "nft add rule inet cybertron transit ip saddr @bloques4 drop && "
        "nft add rule inet cybertron transit ip6 saddr @bloques6 drop && "
        "nft add element inet cybertron bloques4 '{' 10.10.10.66 '}'")
    assert act["rollback"] == [["nft", "delete", "element", "inet", "cybertron", "bloques4", "{", "10.10.10.66", "}"]]
    again = ex.block_ip("10.10.10.66", "INC-2", "agent")        # déjà bloquée : aucune nouvelle commande
    assert len(run.calls) == 1 and "déjà bloquée" in again["text"]


def test_iptables_en_secours_et_ipv6(cfg):
    run = FakeRun()
    ex, _ = executor(cfg, run, firewall="auto")
    ex._which = lambda name: "/usr/sbin/iptables" if name == "iptables" else None
    assert ex.firewall() == "iptables"
    ex.block_ip("10.10.10.66", "INC-1")
    assert run.calls[0][0] == ["iptables", "-I", "INPUT", "-s", "10.10.10.66", "-m", "comment", "--comment",
                               "cybertron", "-j", "DROP"]
    ex._which = lambda name: "/usr/sbin/nft"
    assert ex.firewall() == "nftables"
    do, undo = ex.block_commands("fd00::66", "iptables")
    assert do == [["ip6tables", "-I", "INPUT", "-s", "fd00::66", "-m", "comment", "--comment", "cybertron", "-j", "DROP"]]
    assert undo[0][1] == "-D"


def test_verrouillage_par_ssh_avec_sudo(cfg):
    run = FakeRun()
    ex, _ = executor(cfg, run, sudo=True, target={"host": "10.10.10.20", "user": "cybertron",
                                                  "key_path": "/home/ct/.ssh/id_labo", "port": 2222})
    act = ex.lock_account("alice", "INC-3", "analyste.n1")
    assert act["status"] == "executed"
    assert run.calls[0][0] == ["ssh", "-i", "/home/ct/.ssh/id_labo", "-p", "2222", "-o", "BatchMode=yes",
                               "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
                               "cybertron@10.10.10.20", "sudo -n usermod -L -e 1 alice"]
    assert act["rollback"] == [["usermod", "-U", "-e", "", "alice"]]
    # la machine visée est protégée d'office
    assert ex.block_ip("10.10.10.20", "INC-4")["status"] == "refused"


def test_essai_a_blanc_n_execute_rien(cfg):
    run = FakeRun()
    ex, store = executor(cfg, run, dry_run=True)
    act = ex.block_ip("10.10.10.66", "INC-1")
    assert run.calls == [] and act["status"] == "dry_run" and "essai à blanc" in act["text"]
    assert act["command"][-1].endswith("bloques4 '{' 10.10.10.66 '}'")
    res = ex.rollback(act["action_id"], "analyste.n1")
    assert run.calls == [] and res["ok"] and store.get_real_action(act["action_id"])["status"] == "rolled_back"


@pytest.mark.parametrize("ip, why", [("8.8.8.8", "hors du réseau"), ("10.10.10.1", "liste blanche"),
                                     ("10.10.10.200", "liste blanche"), ("127.0.0.1", "liste blanche"),
                                     ("pas-une-ip", "invalide")])
def test_refus_hors_labo_et_liste_blanche_ip(cfg, ip, why):
    run = FakeRun()
    ex, store = executor(cfg, run)
    act = ex.block_ip(ip, "INC-1")
    assert act["status"] == "refused" and why in act["text"] and run.calls == []
    audit = store.audit_records("real_action")[-1]
    assert audit["decision"] == "refused" and why in audit["action_taken"]


@pytest.mark.parametrize("user", ["root", "labadmin", "../etc", ""])
def test_refus_comptes_proteges(cfg, user):
    run = FakeRun()
    ex, _ = executor(cfg, run)
    assert ex.lock_account(user, "INC-1")["status"] == "refused" and run.calls == []


def test_echec_et_delai_depasse_journalises(cfg):
    ex, store = executor(cfg, FakeRun(returncode=1))
    assert ex.block_ip("10.10.10.66", "INC-1")["status"] == "failed"
    ex, store = executor(cfg, FakeRun(exc=subprocess.TimeoutExpired("nft", 7)))
    act = ex.lock_account("alice", "INC-2")
    assert act["status"] == "failed" and "délai dépassé" in act["output"]
    with pytest.raises(ValueError):            # une action en échec ne s'annule pas
        ex.rollback(act["action_id"], "analyste.n1")


def test_annulation_reelle_et_audit_scelle(cfg):
    run = FakeRun()
    ex, store = executor(cfg, run)
    act = ex.lock_account("alice", "INC-1", "analyste.n1")
    with pytest.raises(ValueError):
        ex.rollback(act["action_id"], "")
    res = ex.rollback(act["action_id"], "analyste.n2")
    assert res["ok"] and run.calls[-1][0] == ["usermod", "-U", "-e", "", "alice"]
    a = store.get_real_action(act["action_id"])
    assert a["status"] == "rolled_back" and a["rolled_back_by"] == "analyste.n2"
    with pytest.raises(ValueError):
        ex.rollback(act["action_id"], "analyste.n2")                # déjà annulée
    types = [r["record_type"] for r in store.audit_records()]
    assert types == ["real_action", "real_rollback"]
    meta = store.audit_records("real_action")[0]["detection_metadata"]
    assert meta["command"] == ["usermod", "-L", "-e", "1", "alice"] and meta["dry_run"] is False
    assert store.verify_audit()["ok"]
    assert ex.lock_account("alice", "INC-5")["status"] == "executed"   # de nouveau verrouillable


@pytest.mark.parametrize("response, message", [
    ({"mode": "reel"}, "simulated ou real"),
    ({"mode": "real", "target": {"host": "8.8.8.8", "user": "u", "key_path": "k"}}, "sort du réseau"),
    ({"mode": "real", "target": {"host": "victime.lab"}}, "pas de nom d'hôte"),
    ({"mode": "real", "target": {"host": "10.0.0.20"}}, "key_path"),
    ({"firewall": "pf"}, "nftables"),
    ({"timeout_seconds": 0}, "timeout_seconds"),
    ({"whitelist": {"ips": ["n'importe quoi"]}}, "whitelist"),
])
def test_configuration_de_reponse_validee_au_demarrage(response, message):
    with pytest.raises(LabSafetyError, match=message):
        load_config(overrides={"response": response})


def test_reseau_du_labo_public_refuse():
    with pytest.raises(LabSafetyError, match="sort du laboratoire"):
        load_config(overrides={"lab": {"networks": ["0.0.0.0/0"]}})


# --------------------------------------------------------------------------- playbooks en mode réel
def _agent(cfg, run, **response):
    c = real_cfg(cfg, **response)
    agent = CyberTronAgent(c, store=Store(c["paths"]["database"], c["paths"]["audit_jsonl"]), detector=None,
                           explain=False)
    agent.responder._run = run
    agent.responder._which = lambda name: None
    return agent


def _brute(ip="10.10.10.66"):
    return [json.dumps({"type": "auth", "timestamp": f"2026-11-02T10:00:{i:02d}Z", "user": "root", "src_ip": ip,
                        "status": "failure"}) for i in range(6)]


def test_blocage_automatique_reel_par_le_playbook(cfg):
    run = FakeRun()
    agent = _agent(cfg, run)
    inc = agent.ingest_lines(_brute())[0]
    assert inc["status"] == "AUTO_EXECUTED" and "IP 10.10.10.66 bloquée (réel, nftables)" in inc["action_taken"]
    assert len(run.calls) == 1 and agent.store.real_actions()[0]["incident_id"] == inc["incident_id"]


def test_quarantaine_attend_la_validation_humaine(cfg):
    run = FakeRun()
    agent = _agent(cfg, run)
    lines = [json.dumps({"type": "privilege", "timestamp": "2026-11-02T10:00:00Z", "user": "alice",
                         "command": "usermod -aG sudo alice", "required_level": "root", "granted": True})]
    inc = agent.ingest_lines(lines)[0]
    assert inc["status"] == PENDING and run.calls == [] and agent.store.real_actions() == []
    assert "isolation du compte : en attente de validation humaine" in inc["action_taken"]
    done = agent.human_decision(inc["incident_id"], "approve", "analyste.n1", "ajout au groupe sudo confirmé")
    assert done["status"] == EXECUTED and "quarantaine : compte alice verrouillé (réel" in done["action_taken"]
    assert run.calls[0][0] == ["usermod", "-L", "-e", "1", "alice"]
    assert agent.store.real_actions()[0]["operator"] == "analyste.n1"


def test_rejet_humain_aucune_commande(cfg):
    run = FakeRun()
    agent = _agent(cfg, run)
    lines = [json.dumps({"type": "privilege", "timestamp": "2026-11-02T10:00:00Z", "user": "bob",
                         "command": "visudo", "required_level": "root", "granted": True})]
    inc = agent.ingest_lines(lines)[0]
    agent.human_decision(inc["incident_id"], "reject", "analyste.n1", "maintenance prévue")
    assert run.calls == []


def test_mesures_toujours_simulees(cfg, lab_data, monkeypatch):
    """evaluate, validation croisée et bench ne créent jamais d'exécuteur réel, même en mode real."""
    import cybertron.response as response
    from cybertron.pipeline import evaluate, train

    def interdit(*a, **k):
        raise AssertionError("exécuteur réel créé pendant une mesure")
    c = real_cfg(cfg)
    det = train(c, lab_data["train"], save=False)
    monkeypatch.setattr(response.ResponseExecutor, "__init__", interdit)
    m = evaluate(c, det, lab_data["test"])
    assert m["incidents"] > 0
    with pytest.raises(AssertionError):
        CyberTronAgent(c, store=Store(":memory:"), detector=det, explain=False)


# --------------------------------------------------------------------------- CLI : ecouter, train --depuis-reels
def _cli_cfg(tmp_path, **extra):
    data = yaml.safe_load(Path(load_config.__globals__["DEFAULT_CONFIG"]).read_text(encoding="utf-8"))
    data["paths"] = {**data["paths"], "data_dir": str(tmp_path), "database": str(tmp_path / "t.db"),
                     "audit_jsonl": str(tmp_path / "audit.jsonl"), "models_dir": str(tmp_path / "models"),
                     "reports_dir": str(tmp_path / "reports"), "real_normal": str(tmp_path / "reels.jsonl"),
                     "connector_status": str(tmp_path / "status.json")}
    data["llm"] = {**data["llm"], "url": "http://127.0.0.1:9", "timeout_seconds": 1}
    for k, v in extra.items():
        data[k] = {**data.get(k, {}), **v}
    f = tmp_path / "settings.yaml"
    f.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return str(f)


def _normal_auth(tmp_path, n=60):
    log = tmp_path / "normal.log"
    users = ["alice", "bob", "carol"]
    log.write_text("".join(
        f"Nov 1{2 + i // 30} {8 + (i % 30) // 3:02d}:{(i * 7) % 60:02d}:00 victime sshd[{i}]: Accepted publickey for "
        f"{users[i % 3]} from 10.10.10.{30 + i % 3} port {5000 + i} ssh2\n" for i in range(n)), encoding="utf-8")
    return log


def test_cli_ecouter_collecter_puis_train_depuis_reels(tmp_path, capsys, lab_data):
    log = _normal_auth(tmp_path)
    conf = _cli_cfg(tmp_path, connector={"enabled": True, "timezone": "UTC", "year": 2026,
                                         "sources": {"auth": {"type": "auth_log", "path": str(log)}}})
    assert main(["--config", conf, "train", "--depuis-reels"]) == 1
    assert "ecouter --collecter" in capsys.readouterr().out
    assert main(["--config", conf, "ecouter", "--collecter"]) == 0
    assert "60 événement(s) collecté(s)" in capsys.readouterr().out
    # sans modèle en service : la candidate devient le premier modèle
    assert main(["--config", conf, "train", "--depuis-reels", "--reels-seulement", "--operateur", "equipe"]) == 0
    out = capsys.readouterr().out
    assert "premier modèle" in out and "privilege, network" in out
    # avec un modèle en service : promotion conditionnelle sur la journée de validation
    with open(tmp_path / "train_normal.jsonl", "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps(e.raw) + "\n" for e in lab_data["train"])
    with open(tmp_path / "validation_day.jsonl", "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps({**e.raw, **e.truth}) + "\n" for e in lab_data["validation"])
    assert main(["--config", conf, "train", "--depuis-reels"]) == 0
    out = capsys.readouterr().out
    assert "Promotion conditionnelle : " in out and ("promu" in out or "rejeté" in out)
    cfg = load_config(conf)
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    assert [r["operator"] if "operator" in r else r["human_operator_id"] for r in store.audit_records("retrain")] \
        == ["equipe", "cli"]
    reg = json.loads((tmp_path / "models" / "registry.json").read_text(encoding="utf-8"))
    assert len(reg) == 2 and reg[-1].get("promotion")


def test_cli_ecouter_analyse_actions_et_annuler(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("".join(f"Nov 15 10:00:{i:02d} victime sshd[9]: Failed password for root from 10.10.10.66 "
                           f"port {4000 + i} ssh2\n" for i in range(8)), encoding="utf-8")
    conf = _cli_cfg(tmp_path, connector={"enabled": True, "timezone": "UTC", "year": 2026,
                                         "sources": {"auth": {"type": "auth_log", "path": str(log)}}},
                    response={"mode": "real", "dry_run": True})
    assert main(["--config", conf, "ecouter", "--no-llm"]) == 0
    out = capsys.readouterr().out
    assert "essai à blanc" in out and "PB-ALERT-BLOCK" in out and "1 incident(s)" in out
    assert main(["--config", conf, "actions", "--details"]) == 0
    out = capsys.readouterr().out
    action_id = out.split("ACT-", 1)[1][:8]
    assert "block_ip" in out and "dry_run" in out and "nft delete element" in out
    assert main(["--config", conf, "annuler", f"ACT-{action_id}", "--operateur", "analyste.n1"]) == 0
    assert "essai à blanc" in capsys.readouterr().out
    assert main(["--config", conf, "verify-audit"]) == 0


def test_cli_connecteur_desactive(tmp_path, capsys):
    assert main(["--config", _cli_cfg(tmp_path), "ecouter"]) == 1
    assert "connector.enabled" in capsys.readouterr().out


# --------------------------------------------------------------------------- tableau de bord
def test_tableau_de_bord_mode_connecteur_et_annulation(tmp_path, monkeypatch):
    import streamlit as st
    from streamlit.testing.v1 import AppTest

    from cybertron import auth
    st.cache_resource.clear()          # l'agent du tableau de bord est mis en cache : repartir de cette config
    conf = _cli_cfg(tmp_path, response={"mode": "real", "dry_run": True})
    monkeypatch.setenv("CYBERTRON_CONFIG", conf)
    cfg = load_config(conf)
    auth.add_analyst(cfg, "analyste.test", "Labo-Test-2026!")
    store = Store(cfg["paths"]["database"], cfg["paths"]["audit_jsonl"])
    act = ResponseExecutor(cfg, store).block_ip("10.10.10.66", None, "agent")
    app = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    at = AppTest.from_file(str(app), default_timeout=120)
    at.run()
    assert not at.exception
    text = " ".join(m.value for m in at.sidebar.markdown)
    assert "Réponses : réel sur machine locale, essai à blanc" in text
    assert "Connecteur : jamais lancé" in text
    assert not [b for b in at.sidebar.button if b.label == "Annuler l'action"]      # réservé à l'analyste
    at.sidebar.text_input[0].input("analyste.test")
    at.sidebar.text_input[1].input("Labo-Test-2026!")
    at.sidebar.button[0].click().run()
    [b for b in at.sidebar.button if b.label == "Annuler l'action"][0].click().run()
    assert not at.exception
    assert Store(cfg["paths"]["database"]).get_real_action(act["action_id"])["rolled_back_by"] == "analyste.test"
    st.cache_resource.clear()


def test_reseau_interne_reglable_pour_dst_is_external(cfg):
    from cybertron.features import engine_from_config
    from cybertron.parser import parse_record
    ev = parse_record({"type": "network", "timestamp": "2026-11-02T10:00:00Z", "src_ip": "10.10.10.20",
                       "dst_ip": "10.10.10.200", "dst_port": 443, "bytes_out": 10, "requests": 1})
    assert engine_from_config(cfg).compute(ev)["dst_is_external"] == 0                  # RFC 1918 : interne
    c = load_config(overrides={**{k: cfg[k] for k in ("paths", "llm")},
                               "lab": {"internal_networks": ["10.10.10.0/25"]}})
    assert engine_from_config(c).compute(ev)["dst_is_external"] == 1                    # machine de l'attaquant
