"""Summarise a model-selection run: accuracy (Wilson 95% CI), per-category accuracy,
throughput, VRAM/RAM peaks and context-usage flags -> <run_id>_summary.md/.csv."""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import statistics
from pathlib import Path

OUT = Path("experiments/results/model_selection")
RAW = Path("experiments/results/raw/model_selection")
THRESHOLD = 0.85
UNITS = {"b": 1, "kib": 1024, "mib": 1024**2, "gib": 1024**3, "kb": 1e3, "mb": 1e6, "gb": 1e9}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def to_mib(s: str) -> float | None:
    m = re.match(r"\s*([\d.]+)\s*([a-zA-Z]+)", s)
    return float(m.group(1)) * UNITS[m.group(2).lower()] / 1024**2 if m and m.group(2).lower() in UNITS else None


def peak_vram(path: Path) -> float | None:
    vals = [float(r[1]) for r in csv.reader(path.open()) if len(r) > 1 and r[1]] if path.exists() else []
    return max(vals) if vals else None


def peak_ram(path: Path) -> float | None:
    vals = []
    if path.exists():
        for line in path.read_text().splitlines():
            parts = line.split(",", 1)
            if len(parts) == 2 and (v := to_mib(parts[1].split("/")[0])) is not None:
                vals.append(v)
    return max(vals) if vals else None


def baseline(path: Path) -> dict[str, float]:
    out = {}
    if path.exists():
        for r in csv.DictReader(path.open()):
            if r["used_mib"]:
                out[r["phase"]] = float(r["used_mib"])
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--run-id", required=True)
    a = p.parse_args()

    rows_out = []
    md = [f"# Selección de modelo — run `{a.run_id}`", ""]
    for meta_path in sorted(OUT.glob(f"{a.run_id}_*.meta.json")):
        meta = json.loads(meta_path.read_text())
        base = meta_path.name.removesuffix(".meta.json")
        rows = list(csv.DictReader((OUT / f"{base}.csv").open()))
        k, n = sum(int(r["correct"]) for r in rows), len(rows)
        lo, hi = wilson(k, n)
        cats = {}
        for r in rows:
            c = cats.setdefault(r["category"], [0, 0])
            c[0] += int(r["correct"])
            c[1] += 1
        eval_tps = [float(r["eval_tps"]) for r in rows if r["eval_tps"]]
        prompt_tps = [float(r["prompt_tps"]) for r in rows if r["prompt_tps"]]
        lat = [float(r["total_s"]) for r in rows]
        base_v = baseline(RAW / f"{base}_vram_baseline.csv")
        vpk = peak_vram(RAW / f"{base}_vram.csv")
        summary = {
            "model": meta["model"], "mode": meta["mode"], "digest": meta["model_digest"][:12],
            "n": n, "correct": k, "accuracy": round(k / n, 4) if n else None,
            "ci95_low": round(lo, 4), "ci95_high": round(hi, 4),
            "meets_85": (k / n >= THRESHOLD) if n else False,
            "eval_tps_median": round(statistics.median(eval_tps), 1) if eval_tps else None,
            "prompt_tps_median": round(statistics.median(prompt_tps), 1) if prompt_tps else None,
            "latency_s_median": round(statistics.median(lat), 2) if lat else None,
            "gpu_fraction": meta["gpu_fraction"],
            "model_loaded_mib": round(meta["loaded_size_bytes"] / 1024**2),
            "model_in_vram_mib": round(meta["loaded_size_vram_bytes"] / 1024**2),
            "vram_used_before_mib": base_v.get("before"), "vram_used_peak_mib": vpk,
            "vram_used_after_mib": base_v.get("after"),
            "ram_container_peak_mib": round(r) if (r := peak_ram(RAW / f"{base}_ram.csv")) else None,
            "ctx_over_90": sum(int(r["ctx_over_90"]) for r in rows),
            "ctx_usage_max_pct": max((float(r["ctx_usage_pct"]) for r in rows), default=None),
            "egress_ok": meta["egress_check"].get("ok"),
        }
        rows_out.append(summary)
        md += [
            f"## {meta['model']} ({meta['mode'].upper()})",
            f"- Ollama {meta['ollama_version']} · digest `{meta['model_digest'][:12]}` · "
            f"sampling {meta['sampling']} · think=false · seeds {meta['seeds']}",
            f"- **Llamadas correctas: {k}/{n} = {100 * k / n:.1f}%** (IC95% Wilson {100 * lo:.1f}–{100 * hi:.1f}%) "
            f"→ {'cumple' if summary['meets_85'] else 'NO cumple'} el umbral del 85%",
            "- Por categoría: " + ", ".join(f"{c} {v[0]}/{v[1]}" for c, v in sorted(cats.items())),
            f"- Throughput (mediana): generación {summary['eval_tps_median']} tok/s · prompt "
            f"{summary['prompt_tps_median']} tok/s · latencia {summary['latency_s_median']} s",
            f"- Modelo cargado: {summary['model_loaded_mib']} MiB, en VRAM {summary['model_in_vram_mib']} MiB "
            f"(fracción GPU {summary['gpu_fraction']}) → "
            f"{'cabe entero en GPU' if summary['gpu_fraction'] == 1 else 'descarga parcial a CPU' if summary['gpu_fraction'] else 'CPU'}",
            f"- VRAM usada (GPU completa): antes {summary['vram_used_before_mib']} · pico {vpk} · "
            f"después {summary['vram_used_after_mib']} MiB · RAM pico del contenedor {summary['ram_container_peak_mib']} MiB",
            f"- Contexto: uso máximo {summary['ctx_usage_max_pct']}%, ejecuciones >90%: {summary['ctx_over_90']}",
            f"- Egress bloqueado durante la ejecución: {summary['egress_ok']}",
            "",
        ]
        fails = [r for r in rows if r["correct"] == "0"]
        if fails:
            md.append("| Tarea | Rep | Motivo | Herramienta | Argumentos |")
            md.append("|---|---|---|---|---|")
            md += [f"| {r['task_id']} | {r['rep']} | {r['fail_reason']} | {r['called_tool']} | "
                   f"`{r['called_args'][:80].replace('|', '/')}` |" for r in fails]
            md.append("")

    (OUT / f"{a.run_id}_summary.md").write_text("\n".join(md))
    if rows_out:
        with (OUT / f"{a.run_id}_summary.csv").open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows_out[0]))
            w.writeheader()
            w.writerows(rows_out)
    print("\n".join(md))


if __name__ == "__main__":
    main()
