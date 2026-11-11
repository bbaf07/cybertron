from cybertron.parser import ParseStats, parse_line, parse_lines
from conftest import line

import pytest
from cybertron.parser import ParseError


def test_normalise_horodatage_utilisateur_et_statut():
    e = parse_line(line(type="auth", timestamp="2026-11-02T11:00:00+01:00", user="  ALICE ",
                        src_ip="10.0.1.11", status="Échec", label="normal", scenario_id="normal"))
    assert e.ts.isoformat() == "2026-11-02T10:00:00+00:00"   # converti en UTC
    assert e.fields["user"] == "alice"                         # minuscules
    assert e.fields["status"] == "failure"                     # statut uniformisé
    assert "label" not in e.raw and e.truth["label"] == "normal"  # vérité terrain mise de côté


def test_horodatage_sans_fuseau_considere_utc():
    e = parse_line(line(type="privilege", timestamp="2026-11-02T03:00:00", user="Bob",
                        command="sudo ls", required_level="ROOT", granted=False))
    assert e.ts.hour == 3 and e.fields["required_level"] == "root"


@pytest.mark.parametrize("bad, reason", [
    ("{pas du json", "JSON invalide"),
    (line(type="inconnu", timestamp="2026-11-02T10:00:00Z"), "type inconnu"),
    (line(type="auth", timestamp="2026-11-02T10:00:00Z", user="a", status="success"), "champ manquant: src_ip"),
    (line(type="network", timestamp="2026-11-02T10:00:00Z", src_ip="10.0.0.1", dst_ip="10.0.0.2",
          dst_port="443", bytes_out=10, requests=1), "type invalide: dst_port"),
    (line(type="network", timestamp="2026-11-02T10:00:00Z", src_ip="10.0.0.1", dst_ip="10.0.0.2",
          dst_port=70000, bytes_out=10, requests=1), "port hors plage"),
    (line(type="auth", timestamp="hier", user="a", src_ip="10.0.0.1", status="success"), "horodatage invalide"),
    (line(type="auth", timestamp="2026-11-02T10:00:00Z", user="a", src_ip="999.1.1.1", status="success"),
     "src_ip invalide"),
])
def test_ligne_invalide_rejetee(bad, reason):
    with pytest.raises(ParseError, match=reason):
        parse_line(bad)


def test_flux_continue_malgre_lignes_corrompues():
    good = line(type="auth", timestamp="2026-11-02T10:00:00Z", user="a", src_ip="10.0.0.1", status="success")
    stats = ParseStats()
    events = list(parse_lines(["{corrompu", good, "", '{"type": "auth"}', good], stats))
    assert len(events) == 2
    assert stats.accepted == 2 and stats.rejected == 2
