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
