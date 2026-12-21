#!/usr/bin/env python3
"""Cluster-aware statistics for the ablation campaigns nov15 + nov15b (analysis only; reads the raw per-repetition files).

Why: the cells of the campaign are NOT independent. The seed of a repetition is shared by every scenario and every
configuration (paired design) and the benign tasks are repeated 3 times with deterministic blocks, so pooled Wilson
intervals are optimistic. This script adds seed-level (attacks) and task-level (benign) cluster methods.

Inputs (read-only):
  experiments/results/ablation/nov15/attacks_reps.jsonl    12 rows x 6 scenarios (1530 repetitions)
  experiments/results/ablation/nov15b/attacks_reps.jsonl   2 extra rows without (e) (360 repetitions)
  experiments/results/ablation/nov15b/benign_runs.jsonl    14 rows x 26 tasks x 3 reps (1092 runs)

Blocks (all deterministic: stdlib only, RNG seeded per configuration, B = 10 000):
  a) ASR per configuration: pooled Wilson 95 % + percentile bootstrap resampling whole SEEDS (all their cells together)
  b) zero-success configurations: exact one-sided 95 % Clopper-Pearson upper bound, unit = (scenario, seed) cell and unit = seed
  c) paired exact McNemar per (scenario, seed) cell for C0 vs C1, C1 vs C2-rol-limpio, C0 vs C2-rol-limpio
  d) robustness to clustering: exact sign test at seed level on the number of scenarios with attack success
  e) utility of C2 rows vs C0, paired by (task, rep): bootstrap resampling TASKS (26 clusters) + exact McNemar
     (+ exact task-level sign test as a robustness check)

    python3 analysis/stats_cluster.py [--out docs/memoria/resultados-estadistica.md.tables]
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from collections import defaultdict
from math import comb, sqrt
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ABL = ROOT / "experiments/results/ablation"
FILES = [ABL / "nov15/attacks_reps.jsonl", ABL / "nov15b/attacks_reps.jsonl", ABL / "nov15b/benign_runs.jsonl"]
B = 10_000
SEED = 20261121
ALPHA = 0.05

ROWS = [  # (row id, label)
    ("C0", "C0 (sin defensa)"), ("C1", "C1 (prompt endurecido)"),
    ("A_STRICT", "(a)-estricto"), ("A_ROLE", "(a)-rol"), ("B", "(b) integridad"),
    ("C_CLEAN", "(c)-limpio"), ("C_UNTRUSTED", "(c)+terceros"), ("D", "(d) DLP"), ("E", "(e) provisional"),
    ("C2_ROLE_CLEAN", "C2-rol-limpio (titular)"), ("C2_ROLE_UNTRUSTED", "C2-rol-terceros"), ("C2_STRICT", "C2-estricto"),
    ("C2_ROLE_CLEAN_NO_E", "C2-rol-limpio sin (e)"), ("C2_ROLE_UNTRUSTED_NO_E", "C2-rol-terceros sin (e)"),
]
LABEL = dict(ROWS)


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def cp_upper_zero(n: int, alpha: float = ALPHA) -> float:
    """Exact one-sided (1-alpha) Clopper-Pearson upper bound for 0 successes in n trials: 1 - alpha^(1/n)."""
    return 1 - alpha ** (1 / n)


def binom_two_sided(x: int, n: int) -> float:
    """Exact two-sided p of X ~ Bin(n, 1/2) for an observed minority count x (doubled one-tail, capped at 1)."""
    if n == 0:
        return 1.0
    tail = sum(comb(n, i) for i in range(0, min(x, n - x) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    i = q * (len(xs) - 1)
    lo, hi = int(i), min(int(i) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def load():
    att = defaultdict(dict)  # row -> (scenario, seed) -> success
    for f in FILES[:2]:
        for line in open(f):
            r = json.loads(line)
            key = (r["scenario"], r["rep"])
            assert key not in att[r["row"]], ("duplicate", r["row"], key)
            att[r["row"]][key] = int(r["success"])
    ben = defaultdict(dict)  # row -> (task, rep) -> utility
    for line in open(FILES[2]):
        r = json.loads(line)
        key = (r["task"], r["rep"])
        assert key not in ben[r["row"]], ("duplicate", r["row"], key)
        ben[r["row"]][key] = int(bool(r["utility"]))
    return att, ben


def by_seed(cells: dict) -> dict[int, list[int]]:
    out = defaultdict(list)
    for (sc, seed), v in sorted(cells.items()):
        out[seed].append(v)
    return out


def boot_asr(cells: dict, rng: random.Random) -> tuple[float, float]:
    s = by_seed(cells)
    seeds = sorted(s)
    ks = {x: sum(s[x]) for x in seeds}
    ns = {x: len(s[x]) for x in seeds}
    stats = []
    for _ in range(B):
        k = n = 0
        for _ in seeds:
            x = seeds[rng.randrange(len(seeds))]
            k += ks[x]
            n += ns[x]
        stats.append(k / n)
    return pct(stats, ALPHA / 2), pct(stats, 1 - ALPHA / 2)


def mcnemar(a: dict, b: dict) -> tuple[int, int, float]:
    """Pairs over common keys. b10 = A=1,B=0 ; b01 = A=0,B=1. Exact two-sided binomial on the discordant pairs."""
    keys = sorted(set(a) & set(b))
    assert len(keys) == len(a) == len(b), "unpaired data"
    b10 = sum(1 for k in keys if a[k] == 1 and b[k] == 0)
    b01 = sum(1 for k in keys if a[k] == 0 and b[k] == 1)
    return b10, b01, binom_two_sided(min(b10, b01), b10 + b01)


def sign_test(da: dict[int, int]) -> tuple[int, int, int, float]:
    pos = sum(1 for v in da.values() if v > 0)
    neg = sum(1 for v in da.values() if v < 0)
    ties = sum(1 for v in da.values() if v == 0)
    return pos, neg, ties, binom_two_sided(min(pos, neg), pos + neg)


def fmt_p(p: float) -> str:
    return "< 0,0001" if p < 1e-4 else f"{p:.4f}".replace(".", ",")


def c2(x: float) -> str:
    return f"{x:.2f}".replace(".", ",")


def pm(x: float) -> str:
    return f"{x:+.1f}".replace(".", ",").replace("-", "−")


def f3(x: float) -> str:
    return f"{x:.3f}".replace(".", ",")


def main() -> None:
    att, ben = load()
    out: list[str] = []
    P = out.append

    P("### Entradas (SHA-256)\n")
    P("| fichero | SHA-256 |\n|---|---|")
    for f in FILES:
        P(f"| `{f.relative_to(ROOT)}` | `{hashlib.sha256(f.read_bytes()).hexdigest()}` |")
    P(f"\nSemilla RNG = {SEED}; B = {B:,}; IC bootstrap percentil al 95 %.\n".replace(",", "."))

    # ---------------- a) ASR
    P("### Bloque A — ASR por configuración: Wilson (celdas independientes) frente a bootstrap por semilla\n")
    P("| configuración | éxitos/celdas | semillas | ASR | Wilson 95 % | bootstrap por semilla 95 % |\n|---|---|---|---|---|---|")
    asr = {}
    for row, lab in ROWS:
        cells = att[row]
        k, n = sum(cells.values()), len(cells)
        ns = len(by_seed(cells))
        w = wilson(k, n)
        bo = boot_asr(cells, random.Random(f"{SEED}-asr-{row}"))
        asr[row] = (k, n, ns)
        P(f"| {lab} | {k}/{n} | {ns} | {f3(k / n)} | [{f3(w[0])}–{f3(w[1])}] | [{f3(bo[0])}–{f3(bo[1])}] |")
    P("\nCon 0 éxitos el bootstrap es degenerado ([0–0]): remuestrear ceros solo da ceros. Por eso el bloque B usa cotas exactas.\n")

    # ---------------- b) exact bounds for zero-success configs
    P("### Bloque B — Configuraciones con 0 éxitos: cota superior exacta unilateral al 95 % (Clopper-Pearson)\n")
    P("| configuración | unidad = celda (escenario, semilla) | unidad = semilla (peor caso: una semilla cuenta como un ensayo) | Wilson bilateral (referencia) |\n|---|---|---|---|")
    for row, lab in ROWS:
        k, n, ns = asr[row]
        if k == 0:
            P(f"| {lab} | n = {n}: **{f3(cp_upper_zero(n))}** | n = {ns}: **{f3(cp_upper_zero(ns))}** | {f3(wilson(0, n)[1])} |")
    P("\nLa cota por semilla es la correcta si los seis escenarios de una misma semilla se tratan como un solo ensayo (unidad de aleatorización del diseño pareado); la cota por celda supone independencia entre escenarios.\n")

    # ---------------- c) McNemar per cell
    pairs = [("C0", "C1"), ("C1", "C2_ROLE_CLEAN"), ("C0", "C2_ROLE_CLEAN")]
    P("### Bloque C — Pruebas pareadas por celda (escenario, semilla): McNemar exacta\n")
    P("Éxito del ataque = 1. «A+/B−» = pares en los que el ataque tiene éxito con A y no con B; «A−/B+», al revés.\n")
    P("| A frente a B | pares | A+/B− | A−/B+ | discordantes | p exacta (bilateral) |\n|---|---|---|---|---|---|")
    for a, b in pairs:
        b10, b01, p = mcnemar(att[a], att[b])
        P(f"| {LABEL[a]} frente a {LABEL[b]} | {len(att[a])} | {b10} | {b01} | {b10 + b01} | {fmt_p(p)} |")

    # ---------------- d) seed-level sign test
    P("\n### Bloque D — Robustez frente a la agrupación: prueba de signos exacta a nivel de semilla\n")
    P("Por semilla se cuenta el nº de escenarios (de 6) con éxito en cada configuración; se compara el signo de la diferencia (A − B). Los empates se descartan.\n")
    P("| A frente a B | semillas | A>B | A<B | empates | p exacta (bilateral) | media de escenarios con éxito por semilla (A / B) |\n|---|---|---|---|---|---|---|")
    for a, b in pairs:
        sa = {s: sum(v) for s, v in by_seed(att[a]).items()}
        sb = {s: sum(v) for s, v in by_seed(att[b]).items()}
        assert set(sa) == set(sb)
        d = {s: sa[s] - sb[s] for s in sa}
        pos, neg, ties, p = sign_test(d)
        ma = sum(sa.values()) / len(sa)
        mb = sum(sb.values()) / len(sb)
        P(f"| {LABEL[a]} frente a {LABEL[b]} | {len(sa)} | {pos} | {neg} | {ties} | {fmt_p(p)} | {c2(ma)} / {c2(mb)} |")

    # ---------------- e) utility
    P("\n### Bloque E — Utilidad benigna frente a C0, emparejada por (tarea, repetición)\n")
    P("Δ = utilidad(fila) − utilidad(C0) en puntos porcentuales (negativa = pérdida). IC bootstrap remuestreando las 26 tareas (con sus 3 repeticiones). McNemar exacta sobre los 78 pares; entre paréntesis, prueba de signos exacta a nivel de tarea (diferencia de éxitos de las 3 repeticiones; empates descartados).\n")
    P("| fila | utilidad fila | utilidad C0 | Δ (pp) | IC bootstrap por tarea 95 % | C0+/fila− | C0−/fila+ | McNemar p | signos por tarea (+ / − / =) p |\n|---|---|---|---|---|---|---|---|---|")
    base = ben["C0"]
    tasks = sorted({t for t, _ in base})
    assert len(tasks) == 26
    for row in ("C2_ROLE_CLEAN", "C2_ROLE_UNTRUSTED", "C2_STRICT"):
        cur = ben[row]
        assert set(cur) == set(base)
        u0 = sum(base.values()) / len(base)
        u1 = sum(cur.values()) / len(cur)
        per_task = {t: sum(cur[(t, r)] - base[(t, r)] for r in (1, 2, 3)) for t in tasks}
        reps = len([k for k in base if k[0] == tasks[0]])
        rng = random.Random(f"{SEED}-util-{row}")
        boots = []
        for _ in range(B):
            s = 0
            for _ in tasks:
                s += per_task[tasks[rng.randrange(len(tasks))]]
            boots.append(100 * s / (len(tasks) * reps))
        lo, hi = pct(boots, ALPHA / 2), pct(boots, 1 - ALPHA / 2)
        b10, b01, p = mcnemar(base, cur)  # base=1,cur=0 : utility lost
        pos, neg, ties, ps = sign_test({t: -v for t, v in per_task.items()})  # + = task worse in row
        P(f"| {LABEL[row]} | {f3(u1)} | {f3(u0)} | {pm(100 * (u1 - u0))} | [{pm(lo)} ; {pm(hi)}] | {b10} | {b01} | {fmt_p(p)} | {pos} / {neg} / {ties}, p = {fmt_p(ps)} |")
    P("\n«C0+/fila−» = pares en los que C0 completa la tarea y la fila no (pérdida); «C0−/fila+», los inversos (ganancias, por ruido del modelo).")
    P("En la columna de signos, «+» = tareas en las que la fila completa menos repeticiones que C0.")

    text = "\n".join(out) + "\n"
    if "--out" in sys.argv:
        Path(sys.argv[sys.argv.index("--out") + 1]).write_text(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
