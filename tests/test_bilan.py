"""F17 : rapport avant / après (commande ``bilan``)."""

import pytest

from cybertron.bilan import build, robustness, to_html


def test_bilan_exige_demo_et_bench(cfg, tmp_path):
    with pytest.raises(RuntimeError, match="demo"):
        build(cfg, worlds=0, out_dir=tmp_path / "out", progress=lambda *_: None)


def test_html_autonome_et_echappe():
    page = to_html("# Titre\n\n- **gras** et `code`\n\n| a | b |\n|---|---|\n| <x> | 2 |", "T")
    assert "<h1>Titre</h1>" in page and "<strong>gras</strong>" in page and "<code>code</code>" in page
    assert "<td>&lt;x&gt;</td>" in page and "<script" not in page


def test_robustesse_un_monde_sans_regression(cfg):
    rows = robustness(cfg, [9000], progress=lambda *_: None)
    for scenario in ("connues", "nouvelles"):
        r = rows[scenario][0]
        assert r["recall"][1] >= r["recall"][0]          # l'adaptation promue ne fait jamais perdre d'attaques
    assert rows["nouvelles"][0]["recall"][1] - rows["nouvelles"][0]["recall"][0] >= 0.10   # P4
