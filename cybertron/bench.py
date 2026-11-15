"""Mesures de performance : débit d'ingestion (P5), temps d'entraînement (P9), mémoire (P10).

``python -m cybertron bench`` rejoue des journées simulées dans l'agent, sans LLM (les explications
passent par les modèles de phrases, comme quand Ollama est absent) et avec une base SQLite en mémoire.

* Débit : événements traités par seconde, de la lecture des lignes JSON à l'incident enregistré
  (parsing, variables, signatures, One-Class SVM, playbook, explication de secours, audit).
* Entraînement : durée de l'apprentissage sur ``train_normal.jsonl`` (10 jours, environ 54 000 événements).
* Mémoire : pic des allocations Python suivies par ``tracemalloc`` (NumPy et scikit-learn compris) et
  pic de mémoire du processus (RSS) quand le système le donne. Le LLM, processus à part, n'est pas compté.
"""

from __future__ import annotations

import gc
import json
import sys
import time
import tracemalloc
from pathlib import Path

from .agent import CyberTronAgent
from .parser import read_jsonl
from .pipeline import train
from .store import Store, utc_now


def peak_rss_mb() -> float | None:
    """Pic de mémoire résidente du processus, en Mo (Linux, macOS, Windows)."""
    try:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024, 1)
    except ImportError:
        pass
    try:  # Windows
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
        c = Counters()
        c.cb = ctypes.sizeof(Counters)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(c), c.cb):
            return round(c.PeakWorkingSetSize / (1024 * 1024), 1)
    except (AttributeError, OSError):
        pass
    return None


def measure_training(cfg: dict, events) -> tuple[object, float]:
    start = time.perf_counter()
    detector = train(cfg, events, save=False)
    return detector, round(time.perf_counter() - start, 3)


def measure_throughput(cfg: dict, detector, events) -> dict:
    agent = CyberTronAgent(cfg, store=Store(":memory:"), detector=detector, explain=False,
                           real_responses=False)
    start = time.perf_counter()
    agent.process_stream(events)
    elapsed = time.perf_counter() - start
    s = agent.stats()
    return {"events": len(events), "seconds": round(elapsed, 3), "events_per_second": round(len(events) / elapsed, 1),
            "incidents": len(agent.store.list_incidents()), "latency_ms_mean": s["latency_ms_mean"],
            "latency_ms_max": s["latency_ms_max"]}


def run_bench(cfg: dict, datasets: list[str] | None = None) -> dict:
    data = Path(cfg["paths"]["data_dir"])
    datasets = datasets or ["test_day.jsonl", "novel_test_day.jsonl", "live_stream.jsonl"]
    gc.collect()
    tracemalloc.start()
    t0 = time.perf_counter()
    train_events = read_jsonl(data / "train_normal.jsonl")
    load_s = round(time.perf_counter() - t0, 3)
    detector, train_s = measure_training(cfg, train_events)
    runs = {}
    for name in datasets:
        if (data / name).exists():
            runs[name] = measure_throughput(cfg, detector, read_jsonl(data / name))
    _, traced_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    total_events = sum(r["events"] for r in runs.values())
    total_s = sum(r["seconds"] for r in runs.values())
    result = {
        "generated_at": utc_now(), "python": sys.version.split()[0], "platform": sys.platform,
        "training": {"events": len(train_events), "load_seconds": load_s, "fit_seconds": train_s},
        "throughput": runs,
        "throughput_overall_events_per_second": round(total_events / total_s, 1) if total_s else None,
        "memory": {"tracemalloc_peak_mb": round(traced_peak / (1024 * 1024), 1), "process_peak_rss_mb": peak_rss_mb()},
        "targets": {"P5_events_per_second": 200, "P9_training_seconds": 300, "P10_memory_mb": 2048},
    }
    reports = Path(cfg["paths"]["reports_dir"])
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "bench.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result
