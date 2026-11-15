from conftest import line, ts

from cybertron.features import FeatureEngine
from cybertron.parser import parse_line
from cybertron.signatures import SignatureEngine


def auth(t, user="alice", ip="198.51.100.7", status="failure"):
    return parse_line(line(type="auth", timestamp=ts(t), user=user, src_ip=ip, status=status))


def test_fenetre_60s_des_echecs():
    eng = FeatureEngine()
    f = [eng.compute(auth(t)) for t in (0, 10, 20, 30)]
    assert f[-1]["failed_logins_60s"] == 4
    later = eng.compute(auth(75))          # les échecs à 0 et 10 s sont sortis de la fenêtre
    assert later["failed_logins_60s"] == 3


def test_comptes_distincts_5min_et_succes_apres_echecs():
    eng = FeatureEngine()
    for i, user in enumerate(["a", "b", "c"]):
        eng.compute(auth(i * 20, user=user))
    f = eng.compute(auth(80, user="d", status="success"))
    assert f["distinct_users_5min"] == 4
    assert f["success_after_fail"] == 1 and f["failures_before_success"] == 3


def test_variables_privilege_et_reseau():
    eng = FeatureEngine(business_start=7, business_end=19)
    p1 = eng.compute(parse_line(line(type="privilege", timestamp="2026-11-02T02:00:00Z", user="bob",
                                     command="sudo cat /etc/shadow", required_level="root", granted=False)))
    p2 = eng.compute(parse_line(line(type="privilege", timestamp="2026-11-02T02:05:00Z", user="bob",
                                     command="sudo ls", required_level="root", granted=True)))
    assert p1["off_hours_privilege"] == 1 and p2["priv_cmds_per_hour"] == 2 and p2["denied_ratio"] == 0.5
    for port in (22, 80, 443):
        n = eng.compute(parse_line(line(type="network", timestamp="2026-11-02T10:00:00Z", src_ip="10.0.1.11",
                                        dst_ip="203.0.113.5", dst_port=port, bytes_out=1000, requests=2)))
    assert n["distinct_dst_ports_60s"] == 3 and n["requests_per_min"] == 6 and n["bytes_out_per_min"] == 3000
    assert n["dst_is_external"] == 1


def test_signature_R_BF_01_au_seuil(cfg):
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    hits = [sig.evaluate("auth", eng.compute(auth(t))) for t in range(0, 10, 2)]
    assert [bool(h) for h in hits] == [False, False, False, False, True]   # seuil = 5 échecs en 60 s
    assert hits[-1][0].trigger == "R-BF-01" and hits[-1][0].attack_type == "brute_force"


def test_signature_R_BF_02_succes_apres_rafale(cfg):
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    for t in (0, 30, 60):
        eng.compute(auth(t))
    found = sig.evaluate("auth", eng.compute(auth(90, status="success")))
    assert any(d.trigger == "R-BF-02" for d in found)


def test_seuils_reglables_par_configuration(cfg):
    cfg["signatures"]["R-BF-01"]["failed_logins_60s"] = 2
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    eng.compute(auth(0))
    assert sig.evaluate("auth", eng.compute(auth(5)))


# ----------------------------------------------------------- signatures privilèges et trafic
def priv(t_iso, user="carol", command="sudo ls", granted=True, level="root"):
    return parse_line(line(type="privilege", timestamp=t_iso, user=user, command=command,
                           required_level=level, granted=granted))


def net(t, port=443, dst="203.0.113.5", bytes_out=1000, src="10.0.1.11"):
    return parse_line(line(type="network", timestamp=ts(t), src_ip=src, dst_ip=dst, dst_port=port,
                           bytes_out=bytes_out, requests=1))


def triggers(found):
    return [d.trigger for d in found]


def test_R_PA_01_root_hors_heures_sauf_compte_autorise(cfg):
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    assert triggers(sig.evaluate("privilege", eng.compute(priv("2026-11-02T02:10:00Z")))) == ["R-PA-01"]
    assert sig.evaluate("privilege", eng.compute(priv("2026-11-02T10:10:00Z"))) == []          # heures ouvrées
    assert sig.evaluate("privilege", eng.compute(priv("2026-11-02T02:10:00Z", user="svc_backup"))) == []
    assert sig.evaluate("privilege", eng.compute(priv("2026-11-02T02:10:00Z", command="su - appuser",
                                                       level="user"))) == []                 # pas root


def test_R_PA_02_ajout_groupe_admin_meme_refuse(cfg):
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    found = sig.evaluate("privilege", eng.compute(priv("2026-11-02T10:00:00Z", command="sudo usermod -aG sudo carol",
                                                        granted=False)))
    assert found[0].trigger == "R-PA-02" and found[0].attack_type == "privilege_abuse"
    assert triggers(sig.evaluate("privilege", eng.compute(priv("2026-11-02T10:01:00Z", user="dan",
                                                                command="sudo useradd -o -u 0 support")))) == ["R-PA-02"]
    assert sig.evaluate("privilege", eng.compute(priv("2026-11-02T10:02:00Z", user="eve",
                                                       command="sudo systemctl restart nginx"))) == []


def test_R_PA_03_refus_repetes(cfg):
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    hits = [sig.evaluate("privilege", eng.compute(priv(f"2026-11-02T10:0{i}:00Z", command="sudo cat /etc/shadow",
                                                        granted=False))) for i in range(3)]
    assert [triggers(h) for h in hits] == [[], [], ["R-PA-03"]]           # seuil : 3 refus en 1 h


def test_R_TR_01_volume_sortant_externe_seulement(cfg):
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    assert triggers(sig.evaluate("network", eng.compute(net(0, bytes_out=12_000_000)))) == ["R-TR-01"]
    # même volume vers le serveur de sauvegarde interne : la règle ne dit rien (le ML reste juge)
    assert sig.evaluate("network", eng.compute(net(0, dst="10.0.5.20", bytes_out=90_000_000, src="10.0.3.30"))) == []
    assert sig.evaluate("network", eng.compute(net(0, bytes_out=60_000, src="10.0.1.12"))) == []


def test_R_TR_02_balayage_de_ports(cfg):
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    hits = [sig.evaluate("network", eng.compute(net(i * 0.5, port=1000 + i, dst="10.0.3.10"))) for i in range(20)]
    assert not any(hits[:19]) and triggers(hits[19]) == ["R-TR-02"]       # 20 ports distincts en 60 s


def test_nouvelles_regles_desactivables(cfg):
    cfg["signatures"]["R-TR-02"]["enabled"] = False
    eng, sig = FeatureEngine(), SignatureEngine(cfg)
    assert not any(sig.evaluate("network", eng.compute(net(i * 0.5, port=2000 + i, dst="10.0.3.10")))
                   for i in range(30))


def test_signatures_sans_faux_positif_et_sans_degrader_le_ml(cfg, lab_data):
    """Sur la journée de test : signatures seules sans faux incident, et One-Class SVM + signatures
    au moins aussi bon que le One-Class SVM avec les seules règles R-BF."""
    from cybertron.pipeline import compare_signatures, train
    detector = train(cfg, lab_data["train"], save=False)
    r = compare_signatures(cfg, detector, lab_data["test"])
    assert r["signatures"]["false_incidents"] == 0
    assert r["signatures"]["recall_by_type"]["privilege_abuse"] == 1.0
    assert r["signatures"]["recall_by_type"]["abnormal_traffic"] == 1.0
    assert r["ml_toutes"]["false_incidents"] <= r["ml_r_bf"]["false_incidents"]
    assert r["ml_toutes"]["false_positive_rate"] <= r["ml_r_bf"]["false_positive_rate"] + 1e-9
    assert r["ml_toutes"]["recall"] >= r["ml_r_bf"]["recall"]
