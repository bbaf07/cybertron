"""P5 (débit ≥ 200 événements/s), P9 (entraînement ≤ 5 min), P10 (mémoire hors LLM ≤ 2 Go)."""

import tracemalloc

from cybertron.bench import measure_throughput, measure_training, peak_rss_mb


def test_debit_temps_entrainement_et_memoire(cfg, lab_data):
    tracemalloc.start()
    detector, fit_seconds = measure_training(cfg, lab_data["train"])
    run = measure_throughput(cfg, detector, lab_data["test"])
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"\nentraînement {fit_seconds} s, débit {run['events_per_second']} év./s, pic Python {peak / 2**20:.0f} Mo, "
          f"RSS {peak_rss_mb()} Mo")
    assert fit_seconds < 300                       # P9
    assert run["events_per_second"] >= 200         # P5
    assert peak < 2 * 1024 ** 3                    # P10 (allocations Python, NumPy et scikit-learn)
    rss = peak_rss_mb()
    assert rss is None or rss < 2048


def test_commande_bench(cfg, lab_data, tmp_path):
    import json

    from cybertron.bench import run_bench
    for name in ("train", "test"):
        target = "train_normal.jsonl" if name == "train" else "test_day.jsonl"
        with open(tmp_path / target, "w", encoding="utf-8") as fh:
            for e in lab_data[name]:
                fh.write(json.dumps(e.raw) + "\n")
    r = run_bench(cfg, datasets=["test_day.jsonl"])
    assert r["throughput"]["test_day.jsonl"]["events_per_second"] > 0
    assert r["memory"]["tracemalloc_peak_mb"] > 0 and r["training"]["fit_seconds"] > 0
